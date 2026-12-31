//! Client-side companion commands. Private keys never cross the HTTP boundary.
use super::*;
use crate::kernel::persist::atomic_write_bytes;
use crate::platform::ca_bundle;
use aws_lc_rs::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use serde_json::{Value, json};
use std::{io::Write, path::Path};
use zeroize::Zeroizing;

pub(super) type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub(super) fn local(url: &str) -> Result<KoiClient> {
    if http::local_endpoint(url).is_none()
        && !url
            .strip_prefix("http://localhost:")
            .is_some_and(|s| s.trim_end_matches('/').parse::<u16>().is_ok())
    {
        return Err("companion credentials require a local loopback Koi URL".into());
    }
    Ok(operator_client(url)?)
}

pub(super) async fn api(
    client: &KoiClient,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> Result<Value> {
    let data = client
        .request_bytes(
            method,
            path,
            body.map(|v| serde_json::to_vec(&v)).transpose()?,
            None,
        )
        .await?;
    Ok(serde_json::from_slice(&data)?)
}

pub(super) async fn mint(client: &KoiClient, workload: &str, aud: &str, ttl: u64) -> Result<Value> {
    api(
        client,
        "POST",
        "/v1/identity/jwt-svid",
        Some(json!({"audience":[aud],"workload":workload,"ttl_secs":ttl})),
    )
    .await
}

const TOKENS: &str = "/v1/workloads/tokens";
pub(super) async fn issue_grant(
    client: &KoiClient,
    owner: &str,
    scope: Option<String>,
    expires: Option<u64>,
) -> Result<Value> {
    api(
        client,
        "POST",
        TOKENS,
        Some(json!({"owner_prefix":owner,"network_scope":scope,"expires_at_ms":expires})),
    )
    .await
}
pub(super) async fn revoke(client: &KoiClient, id: &str) -> Result<Value> {
    if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid workload token id".into());
    }
    api(client, "DELETE", &format!("{TOKENS}/{id}"), None).await
}
pub(super) async fn auth(url: &str, action: AuthAction) -> Result<()> {
    let (response, raw) = match action {
        AuthAction::Rotate => (
            api(&local(url)?, "POST", "/v1/identity/rotate", Some(json!({}))).await?,
            false,
        ),
        AuthAction::Totp(action) => return approval::run(url, action).await,
        AuthAction::Mint(MintArgs {
            workload,
            aud,
            ttl,
            json,
        }) => (mint(&local(url)?, &workload, &aud, ttl).await?, !json),
        AuthAction::Token(TokenAction::Create(CreateArgs {
            owner_prefix,
            owner,
            network_scope,
            expires_at_ms,
            ttl,
        })) => {
            let client = local(url)?;
            let raw = owner.is_some();
            let name = owner.or(owner_prefix).ok_or("missing owner")?;
            let expires = if let Some(seconds) = ttl {
                let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
                Some(
                    u64::try_from(now.as_millis())?
                        .checked_add(seconds.checked_mul(1000).ok_or("invalid TTL")?)
                        .ok_or("invalid expiry")?,
                )
            } else {
                expires_at_ms
            };
            (
                issue_grant(&client, &name, network_scope, expires).await?,
                raw,
            )
        }
        AuthAction::Token(TokenAction::Revoke(RevokeArgs { id })) => {
            (revoke(&local(url)?, &id).await?, false)
        }
        AuthAction::Token(TokenAction::List) => {
            (api(&local(url)?, "GET", TOKENS, None).await?, false)
        }
    };
    if raw {
        println!("{}", response["token"].as_str().ok_or("missing bearer")?);
    } else {
        println!("{response}");
    }
    Ok(())
}

pub(super) async fn roots(client: &KoiClient) -> Result<(Vec<u8>, Vec<u8>)> {
    let root = client
        .request_bytes("GET", "/v1/certmesh/web-root", None, None)
        .await?;
    let bundle = ca_bundle::combined(&root)?;
    Ok((root, bundle))
}

fn output(out: Option<PathBuf>, data: &[u8]) -> Result<()> {
    if let Some(path) = out {
        atomic_write_bytes(&std::path::absolute(path)?, data)?;
    } else {
        std::io::stdout().lock().write_all(data)?;
    }
    Ok(())
}
pub(super) async fn bundle(url: &str, out: Option<PathBuf>) -> Result<()> {
    let (_, pem) = roots(&local(url)?).await?;
    output(out, &pem)
}
pub(super) async fn ssh(
    url: &str,
    SshCertArgs {
        user,
        ttl,
        pubkey,
        out,
    }: SshCertArgs,
) -> Result<()> {
    let path = pubkey
        .or_else(|| std::env::home_dir().map(|h| h.join(".ssh/id_ed25519.pub")))
        .ok_or("specify --pubkey")?;
    let (amount, multiplier) = match ttl.as_bytes().last() {
        Some(b'h') => (&ttl[..ttl.len() - 1], 3600),
        Some(b'm') => (&ttl[..ttl.len() - 1], 60),
        _ => (ttl.trim_end_matches('s'), 1),
    };
    let ttl_secs = amount
        .parse::<u64>()?
        .checked_mul(multiplier)
        .ok_or("invalid TTL")?;
    let key = std::fs::read_to_string(path)?;
    let cert = api(
        &local(url)?,
        "POST",
        "/v1/certmesh/ssh/user-cert",
        Some(json!({"public_key":key.trim(),"principals":[user],"ttl_secs":ttl_secs})),
    )
    .await?;
    output(
        out,
        format!(
            "{}\n",
            cert["certificate"]
                .as_str()
                .ok_or("missing SSH certificate")?
                .trim()
        )
        .as_bytes(),
    )
}

// Re-registering the same key returns the same account and does not exhaust
// the daemon's bounded ACME account journal.
fn account() -> Result<EcdsaKeyPair> {
    let dir = StateDir::open(ca_bundle::data_dir()?.join("certs"))?;
    let path = dir.path("acme-client.key");
    if !path.try_exists()? {
        let key =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
                .map_err(|_| "ACME account generation failed")?;
        atomic_write_bytes(&path, key.as_ref())?;
    }
    let der = Zeroizing::new(std::fs::read(path)?);
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &der)
        .map_err(|_| "invalid ACME account key".into())
}

async fn signed(
    client: &KoiClient,
    url: &str,
    key: &EcdsaKeyPair,
    path: &str,
    kid: Option<&str>,
    payload: Value,
) -> Result<(hyper::HeaderMap, Value)> {
    let (headers, _) = client
        .request_with_headers("GET", "/v1/acme/new-nonce", None, None)
        .await?;
    let nonce = headers
        .get("replay-nonce")
        .ok_or("missing ACME nonce")?
        .to_str()?;
    let mut header =
        json!({"alg":"ES256","nonce":nonce,"url":format!("{}{path}",url.trim_end_matches('/'))});
    if let Some(kid) = kid {
        header["kid"] = json!(kid);
    } else {
        let point = key.public_key().as_ref();
        header["jwk"] = json!({"kty":"EC","crv":"P-256","x":B64.encode(&point[1..33]),"y":B64.encode(&point[33..])});
    }
    let protected = B64.encode(header.to_string());
    let payload = B64.encode(payload.to_string());
    let sig = key
        .sign(
            &SystemRandom::new(),
            format!("{protected}.{payload}").as_bytes(),
        )
        .map_err(|_| "ACME signing failed")?;
    let body =
        json!({"protected":protected,"payload":payload,"signature":B64.encode(sig.as_ref())});
    let (headers, response) = client
        .request_with_headers("POST", path, Some(serde_json::to_vec(&body)?), None)
        .await?;
    Ok((headers, serde_json::from_slice(&response)?))
}

pub(super) fn cert_name(name: &str) -> std::result::Result<String, &'static str> {
    if name.len() > 253 || name.split('.').any(|s| dns_label(s).is_err()) {
        return Err("expected a DNS name");
    }
    Ok(name.to_owned())
}

pub(super) async fn cert_domain(client: &KoiClient, name: &str) -> Result<String> {
    cert_name(name)?;
    let fqdn = if name.contains('.') {
        name.to_ascii_lowercase()
    } else {
        let info = api(client, "GET", "/v1/certmesh/https-info", None).await?;
        format!(
            "{name}.{}.{}",
            info["machine_name"].as_str().ok_or("no machine")?,
            info["suffix"].as_str().ok_or("no space")?
        )
    };
    Ok(fqdn.to_ascii_lowercase())
}

pub(super) async fn issue(url: &str, name: &str, out: &Path, short: bool) -> Result<()> {
    let _lock = lock_output(name, out)?;
    issue_locked(url, name, out, short).await
}

pub(super) fn lock_output(name: &str, out: &Path) -> Result<std::fs::File> {
    cert_name(name)?;
    std::fs::create_dir_all(out)?;
    let lock = std::fs::File::options()
        .write(true)
        .create(true)
        .truncate(false)
        .open(out.join(format!(".{name}.sync.lock")))?;
    lock.try_lock()
        .map_err(|_| "cannot lock certificate output")?;
    Ok(lock)
}

pub(super) async fn issue_locked(url: &str, name: &str, out: &Path, short: bool) -> Result<()> {
    let client = local(url)?;
    let fqdn = cert_domain(&client, name).await?;
    let key = account()?;
    let (headers, _) = signed(
        &client,
        url,
        &key,
        "/v1/acme/new-account",
        None,
        json!({"termsOfServiceAgreed":true}),
    )
    .await?;
    let kid = headers
        .get("location")
        .ok_or("missing ACME account")?
        .to_str()?;
    let profile = if short { "shortlived" } else { "classic" };
    let (_, order) = signed(
        &client,
        url,
        &key,
        "/v1/acme/new-order",
        Some(kid),
        json!({"identifiers":[{"type":"dns","value":fqdn}],"profile":profile}),
    )
    .await?;
    let id = order["finalize"]
        .as_str()
        .and_then(|s| s.strip_suffix("/finalize"))
        .and_then(|s| s.rsplit('/').next())
        .filter(|id| id.len() == 24 && id.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or("invalid ACME order")?;
    let pair = rcgen::KeyPair::generate()?;
    let csr = rcgen::CertificateParams::new(vec![fqdn.clone()])?.serialize_request(&pair)?;
    signed(
        &client,
        url,
        &key,
        &format!("/v1/acme/order/{id}/finalize"),
        Some(kid),
        json!({"csr":B64.encode(csr.der())}),
    )
    .await?;
    let chain = client
        .request_bytes("GET", &format!("/v1/acme/cert/{id}"), None, None)
        .await?;
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let der = CertificateDer::from_pem_slice(&chain)?;
    let (_, leaf) = x509_parser::parse_x509_certificate(&der).map_err(|_| "invalid certificate")?;
    if leaf.public_key().subject_public_key.data.as_ref() != pair.public_key_raw() {
        return Err("certificate key mismatch".into());
    }
    let dir = StateDir::open(out)?;
    let pem = Zeroizing::new(pair.serialize_pem());
    let root = client
        .request_bytes("GET", "/v1/certmesh/web-root", None, None)
        .await?;
    super::cert_sync::validate_export(std::str::from_utf8(&chain)?, &pem, &fqdn, &root)?;
    let key_path = dir.path(&format!("{name}.key"));
    let cert_path = dir.path(&format!("{name}.crt"));
    let previous = match std::fs::read(&key_path) {
        Ok(bytes) => Some(Zeroizing::new(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    // The certificate is the commit point for consumers that watch its path.
    atomic_write_bytes(&key_path, pem.as_bytes())?;
    if let Err(error) = atomic_write_bytes(&cert_path, &chain) {
        if let Some(previous) = previous {
            atomic_write_bytes(&key_path, &previous)?;
        } else {
            std::fs::remove_file(&key_path)?;
        }
        return Err(error.into());
    }
    super::cert_sync::commit_pair(out, name, &chain, pem.as_bytes())?;
    Ok(())
}

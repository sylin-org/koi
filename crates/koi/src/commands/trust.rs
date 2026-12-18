//! `koi trust` — thin presentation/composition over the Trust domain.
//!
//! Platform effects, ownership state, journaling, recovery, status, and events
//! live in `koi-trust`. This module only reads CLI inputs and renders stable
//! output DTOs.

use std::path::Path;

use anyhow::Context;
use koi_trust::{InstallRoot, TrustCore, TrustMutation, TrustPresence, TrustStatus};

use crate::commands::{decode_response, print_json, with_mode, Mode};

#[derive(serde::Serialize)]
struct TrustEntryOutput<'a> {
    name: &'a str,
    installed_at: &'a str,
    fingerprint: &'a str,
    source: &'a str,
    presence: &'a TrustPresence,
}

/// Open an isolated Trust owner only after the top-level mode selector has
/// positively established explicit standalone ownership.
async fn standalone_trust_core(data_dir: &Path) -> anyhow::Result<TrustCore> {
    TrustCore::open(data_dir.to_path_buf())
        .await
        .context("opening the standalone Trust domain")
}

pub async fn install(
    pem_path: &Path,
    json: bool,
    data_dir: &Path,
    mode: Mode,
) -> anyhow::Result<()> {
    let pem = std::fs::read_to_string(pem_path)
        .with_context(|| format!("reading certificate file {}", pem_path.display()))?;
    let name = derive_name(pem_path);
    let source = pem_path.display().to_string();
    let local_request = InstallRoot {
        name: name.clone(),
        source: source.clone(),
        certificate_pem: pem.clone(),
    };
    let client_name = name.clone();
    let client_source = source.clone();
    let client_pem = pem.clone();
    let mutation: TrustMutation = with_mode(
        mode,
        || async move {
            Ok(standalone_trust_core(data_dir)
                .await?
                .install(local_request)
                .await?)
        },
        |client| async move {
            decode_response(
                client.trust_install(&client_name, &client_source, &client_pem)?,
                "Trust install",
            )
        },
    )
    .await?;
    let fingerprint = mutation
        .fingerprint
        .as_deref()
        .context("the Trust domain returned an install result without a certificate fingerprint")?;

    if json {
        print_json(&serde_json::json!({
            "installed": {
                "name": name,
                "fingerprint": fingerprint,
                "changed": mutation.changed,
                "warning": mutation.warning,
            }
        }))?;
    } else if mutation.changed {
        println!("Installed CA \"{name}\" (sha256: {fingerprint})");
        eprintln!("The CA is present in the OS trust store.");
        if let Some(warning) = mutation.warning {
            eprintln!("Warning: {warning}");
        }
    } else {
        println!("CA \"{name}\" is already present (sha256: {fingerprint}).");
    }
    Ok(())
}

pub async fn list(json: bool, data_dir: &Path, mode: Mode) -> anyhow::Result<()> {
    let status: TrustStatus = with_mode(
        mode,
        || async move {
            let core = standalone_trust_core(data_dir).await?;
            Ok(core.status().as_ref().clone())
        },
        |client| async move { decode_response(client.trust_status()?, "Trust status") },
    )
    .await?;

    if json {
        let roots = status
            .roots
            .iter()
            .map(|root| TrustEntryOutput {
                name: &root.name,
                installed_at: &root.installed_at,
                fingerprint: &root.fingerprint,
                source: &root.source,
                presence: &root.presence,
            })
            .collect::<Vec<_>>();
        print_json(&serde_json::json!({ "roots": roots }))?;
        return Ok(());
    }

    if status.roots.is_empty() {
        println!("No Koi-installed CA roots.");
        return Ok(());
    }
    println!(
        "{:<28}  {:<20}  {:<12}  FINGERPRINT (sha256)",
        "NAME", "INSTALLED", "PRESENCE"
    );
    for root in &status.roots {
        let fingerprint = format!(
            "{}...",
            root.fingerprint.chars().take(16).collect::<String>()
        );
        let presence = match root.presence {
            TrustPresence::Present => "present",
            TrustPresence::Missing => "missing",
            TrustPresence::Unavailable { .. } => "unavailable",
        };
        println!(
            "{:<28}  {:<20}  {:<12}  {fingerprint}",
            root.name, root.installed_at, presence
        );
    }
    Ok(())
}

pub async fn remove(name: &str, json: bool, data_dir: &Path, mode: Mode) -> anyhow::Result<()> {
    let mutation: TrustMutation = with_mode(
        mode,
        || async move { Ok(standalone_trust_core(data_dir).await?.remove(name).await?) },
        |client| async move { decode_response(client.trust_remove(name)?, "Trust remove") },
    )
    .await?;
    if json {
        print_json(&serde_json::json!({
            "removed": name,
            "fingerprint": mutation.fingerprint,
            "changed": mutation.changed,
        }))?;
    } else {
        println!("Removed CA \"{name}\" from the OS trust store.");
    }
    Ok(())
}

fn derive_name(pem_path: &Path) -> String {
    let stem = pem_path
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or("koi-root");
    let sanitized = stem
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.') {
                character
            } else {
                '-'
            }
        })
        .collect::<String>()
        .replace("..", "-");
    let safe_stem = sanitized.trim_matches(|character: char| matches!(character, '-' | '_' | '.'));
    let name = format!("koi-{safe_stem}");
    if name.len() <= 4 {
        "koi-root".to_string()
    } else {
        name
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use super::*;

    fn json_server_once(status: u16, body: String) -> (String, std::thread::JoinHandle<String>) {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut buffer = [0_u8; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = stream.read(&mut buffer).unwrap();
                assert!(read > 0);
                request.extend_from_slice(&buffer[..read]);
            }
            write!(
                stream,
                "HTTP/1.1 {status} Test\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
            String::from_utf8(request).unwrap()
        });
        (format!("http://{address}"), server)
    }

    #[test]
    fn derives_safe_stable_names() {
        assert_eq!(derive_name(Path::new("./My Root:CA.pem")), "koi-My-Root-CA");
        assert_eq!(derive_name(Path::new("....pem")), "koi-root");
        assert!(!derive_name(Path::new("../root.pem")).contains(".."));
    }

    #[test]
    fn public_list_dto_cannot_gain_pem_by_aggregate_expansion() {
        let root = koi_trust::TrustRootStatus {
            name: "root".into(),
            installed_at: "now".into(),
            fingerprint: "abc".into(),
            source: "test".into(),
            presence: TrustPresence::Present,
            warning: None,
        };
        let json = serde_json::to_string(&TrustEntryOutput {
            name: &root.name,
            installed_at: &root.installed_at,
            fingerprint: &root.fingerprint,
            source: &root.source,
            presence: &root.presence,
        })
        .unwrap();
        assert!(!json.contains("certificate"));
        assert!(!json.contains("pem"));
    }

    #[tokio::test]
    async fn list_does_not_create_or_reconcile_trust_storage() {
        let data_dir = std::env::temp_dir().join(format!(
            "koi-cli-trust-list-{}",
            koi_common::id::generate_short_id()
        ));
        let _ = std::fs::remove_dir_all(&data_dir);

        list(true, &data_dir, Mode::Standalone).await.unwrap();

        assert!(
            !data_dir.exists(),
            "a read-only list must not create a lock or state directory"
        );
    }

    #[tokio::test]
    async fn client_list_uses_only_the_selected_daemon_and_strictly_decodes_status() {
        let data_dir = std::env::temp_dir().join(format!(
            "koi-cli-trust-client-list-{}",
            koi_common::id::generate_short_id()
        ));
        let _ = std::fs::remove_dir_all(&data_dir);
        let body = serde_json::to_string(&TrustStatus::default()).unwrap();
        let (endpoint, request) = json_server_once(200, body);

        list(
            true,
            &data_dir,
            Mode::Client {
                endpoint,
                token: "owner-token".into(),
            },
        )
        .await
        .unwrap();

        let request = request.join().unwrap().to_ascii_lowercase();
        assert!(request.starts_with("get /v1/trust/status "));
        assert!(request.contains("x-koi-token: owner-token\r\n"));
        assert!(
            !data_dir.exists(),
            "client mode must not open a second local Trust owner"
        );

        let (endpoint, request) = json_server_once(200, "{}".into());
        let error = list(
            true,
            &data_dir,
            Mode::Client {
                endpoint,
                token: "owner-token".into(),
            },
        )
        .await
        .expect_err("missing Trust status fields must be rejected");
        assert!(error.to_string().contains("invalid Trust status response"));
        request.join().unwrap();
        assert!(!data_dir.exists());
    }
}

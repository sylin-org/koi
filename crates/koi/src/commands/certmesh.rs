//! `koi certmesh`: founding, the sheet check, status and approval (plan
//! Phase 3), thin over the service's local authority socket.
//!
//! The socket sits in Certmesh's state folder, in a folder that only Koi's
//! account and administrators reach, so the operating system decides who
//! may found or approve. No token is read or sent. Founding's words are
//! generated, shown and checked here; the service never sees them.

use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use koi_certmesh::document::{self as doc, Mode, PublicKey};
use koi_certmesh::{authority, founding, words::Secret};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::cli::{CertmeshCodeCommand, CertmeshSubcommand};

fn state_dir(data_dir: &Path) -> PathBuf {
    koi_compose::cores::PersistencePaths::from_data_dir(data_dir)
        .certmesh_state()
        .to_path_buf()
}

async fn ask(state: &Path, request: Value) -> anyhow::Result<Value> {
    let state = state.to_path_buf();
    let answer = tokio::task::spawn_blocking(move || authority::ask(&state, &request))
        .await?
        .map_err(|e| match e.kind() {
            io::ErrorKind::PermissionDenied => anyhow::anyhow!(
                "This account may not change the mesh. Run as an administrator, or as Koi's \
                 own account"
            ),
            _ => anyhow::anyhow!(
                "Koi's local authority is not reachable ({e}). Is the Koi service running, \
                 with Certmesh on?"
            ),
        })?;
    if let Some(error) = answer.get("error").and_then(Value::as_str) {
        anyhow::bail!("{error}");
    }
    Ok(answer)
}

fn prompt(input: &mut impl BufRead, text: &str) -> anyhow::Result<Zeroizing<String>> {
    eprint!("{text}");
    io::stderr().flush()?;
    let mut line = Zeroizing::new(String::new());
    if input.read_line(&mut line)? == 0 {
        anyhow::bail!("Input ended");
    }
    Ok(Zeroizing::new(line.trim().to_ascii_lowercase()))
}

fn pairs(list: &[String], flag: &str) -> anyhow::Result<Vec<(String, String)>> {
    list.iter()
        .map(|a| {
            a.split_once('=')
                .map(|(n, k)| (n.to_string(), k.to_string()))
                .ok_or_else(|| anyhow::anyhow!("Use {flag} NAME=KEY-ID"))
        })
        .collect()
}

/// Shows a preview, asks for yes, then approves through the one path with
/// the code and the co-signature the preview says it needs.
async fn confirm_and_approve(
    state: &Path,
    input: &mut impl BufRead,
    preview: Value,
    security_key: Option<PathBuf>,
) -> anyhow::Result<Value> {
    eprintln!("{}", serde_json::to_string_pretty(&preview["changes"])?);
    let yes = prompt(
        input,
        &format!(
            "Sign roster {} with these changes? Type yes: ",
            preview["number"]
        ),
    )?;
    if yes.as_str() != "yes" {
        anyhow::bail!("Not confirmed. Nothing was signed");
    }
    let mut approve = json!({"op": "approve", "prepared": preview["prepared"], "confirmed": true});
    if preview["requires"]["code"] == json!(true) {
        let code = prompt(input, "Authenticator code (blank if a session is open): ")?;
        if !code.is_empty() {
            approve["code"] = json!(code.as_str());
        }
    }
    if !preview["requires"]["cosignature"].is_null() {
        let key = security_key.ok_or_else(|| {
            anyhow::anyhow!(
                "This mesh requires the security key: pass --security-key with its .pub file"
            )
        })?;
        let message = STANDARD.decode(preview["signing_message"].as_str().unwrap_or(""))?;
        eprintln!("Touch the security key.");
        let blob =
            founding::cosign_with_agent(&key, &message).map_err(|e| anyhow::anyhow!("{e}"))?;
        approve["cosignature"] = json!(STANDARD.encode(blob));
    }
    ask(state, approve).await
}

pub async fn run(
    command: &CertmeshSubcommand,
    data_dir: &Path,
    json_out: bool,
) -> anyhow::Result<()> {
    let state = state_dir(data_dir);
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let answer = match command {
        CertmeshSubcommand::Status => ask(&state, json!({"op": "status"})).await?,
        CertmeshSubcommand::Code { command } => match command {
            CertmeshCodeCommand::Enable => ask(&state, json!({"op": "code-enable"})).await?,
            CertmeshCodeCommand::End => ask(&state, json!({"op": "code-end"})).await?,
        },
        CertmeshSubcommand::Change {
            remove,
            admit,
            keeper,
            verify,
            assign_keeper,
            release_keeper,
            mode,
            prepare_only,
            security_key,
        } => {
            let admit: Vec<Value> = pairs(admit, "--admit")?
                .into_iter()
                .map(|(name, key)| {
                    let k = keeper.contains(&name);
                    json!({"name": name, "key": key, "keeper": k})
                })
                .collect();
            let verify: Vec<Value> = pairs(verify, "--verify")?
                .into_iter()
                .map(|(name, key)| json!({"name": name, "key": key}))
                .collect();
            let duties: Vec<Value> = assign_keeper
                .iter()
                .map(|n| json!({"name": n, "keeper": true}))
                .chain(
                    release_keeper
                        .iter()
                        .map(|n| json!({"name": n, "keeper": false})),
                )
                .collect();
            let mut change = json!({"remove": remove, "admit": admit, "verify": verify,
                "duties": duties});
            if let Some(mode) = mode {
                change["mode"] = json!(mode);
            }
            let preview = ask(&state, json!({"op": "prepare", "change": change})).await?;
            if *prepare_only {
                preview
            } else {
                confirm_and_approve(&state, &mut input, preview, security_key.clone()).await?
            }
        }
        CertmeshSubcommand::Approve {
            prepared,
            security_key,
        } => {
            let preview = ask(&state, json!({"op": "preview", "prepared": prepared})).await?;
            confirm_and_approve(&state, &mut input, preview, security_key.clone()).await?
        }
        CertmeshSubcommand::Found {
            name,
            mesh,
            suffix,
            window_hours,
            manual,
            security_key,
        } => {
            let cosigner = security_key
                .as_deref()
                .map(founding::read_security_key)
                .transpose()
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let name = name.clone().unwrap_or_else(founding::default_name);
            let window_s = window_hours
                .checked_mul(3600)
                .ok_or_else(|| anyhow::anyhow!("The window is too long"))?;
            let prepared = ask(&state, json!({"op": "found-prepare"})).await?;
            let hex = |field: &str| -> anyhow::Result<Vec<u8>> {
                let s = prepared[field]
                    .as_str()
                    .ok_or_else(|| anyhow::anyhow!("missing {field}"))?;
                (0..s.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(s.get(i..i + 2).unwrap_or("zz"), 16))
                    .collect::<Result<_, _>>()
                    .map_err(|_| anyhow::anyhow!("bad {field}"))
            };
            let operator = PublicKey::from_slice(&hex("operator_key")?)?;
            let machine: doc::KeyId = hex("machine")?
                .try_into()
                .map_err(|_| anyhow::anyhow!("bad machine key id"))?;
            let secret = Secret::generate()?;
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_millis() as u64);
            let roster = founding::first_roster(
                secret.recovery_public()?,
                operator,
                machine,
                &name,
                suffix,
                window_s,
                now_ms,
                cosigner,
                if *manual {
                    Mode::Manual
                } else {
                    Mode::Automatic
                },
            );
            let pin = doc::roster_hash(&roster.encode());
            {
                let words = secret.words();
                let list: Vec<&str> = words.split(' ').collect();
                let sheet = Zeroizing::new(founding::sheet(mesh, &pin, &words));
                let mut out = io::stdout().lock();
                out.write_all(sheet.as_bytes())?;
                out.flush()?;
                for position in founding::sample(founding::TYPE_BACK, list.len())? {
                    let typed = prompt(&mut input, &format!("Type word {}: ", position + 1))?;
                    if typed.as_str() != list[position] {
                        anyhow::bail!(
                            "That word does not match the sheet. Nothing was signed; run found \
                             again for a new sheet"
                        );
                    }
                }
            }
            let frame = founding::sign_first(&roster, &secret)?;
            drop(secret);
            ask(
                &state,
                json!({"op": "found", "genesis": STANDARD.encode(&frame)}),
            )
            .await?
        }
        CertmeshSubcommand::CheckSheet => {
            let pin = prompt(&mut input, "Pin: ")?;
            let words = prompt(&mut input, "Words, separated by spaces: ")?;
            let held = ask(&state, json!({"op": "first-roster"})).await?;
            let frame = STANDARD.decode(
                held["first"]
                    .as_str()
                    .ok_or_else(|| anyhow::anyhow!("This computer holds no roster"))?,
            )?;
            if !founding::sheet_matches(&frame, &pin, &words)? {
                anyhow::bail!("The sheet does not match this mesh. Nothing was signed");
            }
            json!({"sheet": "matches", "signed": false})
        }
    };
    if json_out {
        println!("{answer}");
    } else {
        println!("{}", serde_json::to_string_pretty(&answer)?);
    }
    Ok(())
}

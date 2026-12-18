//! `koi certmesh`: founding, the sheet check, status and approval (plan
//! Phase 3), and joining (Phase 4): the join string, the window, invites
//! and the batch of waiting requests; and removal, duties, grants and the
//! attention list (Phase 5). Thin over the service's local authority
//! socket.
//!
//! The operating system names who is asking, so it decides who may found
//! or approve: on Linux the socket is in Koi's runtime folder, any account
//! may read through it, and only root may change the mesh; on Windows it
//! sits in a folder that only Koi's account and elevated administrators
//! reach. No token is read or sent. Founding's words are generated, shown
//! and checked here; the service never sees them.
//!
//! On Linux a secret the service makes (the operator key, the code's
//! secret) comes back in the answer; this command, which is root, seals it
//! with the host key and gives the sealed bytes back, and the plaintext is
//! never printed.

use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use koi_certmesh::document::{self as doc, Mode, PublicKey};
use koi_certmesh::{authority, founding, words::Secret};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::cli::{
    CertmeshCodeCommand, CertmeshDutyCommand, CertmeshGrantCommand, CertmeshGuestCommand,
    CertmeshSubcommand, CertmeshWebCommand, CertmeshWindowCommand,
};

/// The local authority's socket: the first that exists among Koi's
/// runtime folders (a desktop session's, then the machine's), or the
/// service's own when none does yet.
fn authority_path(data_dir: &Path) -> PathBuf {
    let paths = koi_compose::cores::PersistencePaths::from_data_dir(data_dir);
    let state = paths.certmesh_state();
    let candidates: Vec<PathBuf> = koi_config::breadcrumb::local_control_candidates()
        .iter()
        .map(|control| {
            koi_crypto::private::authority_socket(state, control.parent().unwrap_or(Path::new("")))
        })
        .collect();
    candidates
        .iter()
        .find(|p| p.exists())
        .cloned()
        .unwrap_or_else(|| paths.certmesh_authority())
}

pub(super) async fn ask(state: &Path, request: Value) -> anyhow::Result<Value> {
    let mut answer = ask_once(state, request).await?;
    // A secret the service made, to seal here (Linux).
    if let Some(Value::Array(carried)) = answer.as_object_mut().and_then(|a| a.remove("seal")) {
        for item in carried {
            let label = item["label"].as_str().unwrap_or("").to_owned();
            let plain = Zeroizing::new(STANDARD.decode(item["secret"].as_str().unwrap_or(""))?);
            let sealed = koi_crypto::private::seal_as(&label, &plain).map_err(|e| {
                anyhow::anyhow!(
                    "The mesh changed, but its {label} could not be sealed ({e}). Run the \
                     command as root"
                )
            })?;
            ask_once(
                state,
                json!({"op": "sealed", "label": label, "sealed": STANDARD.encode(sealed)}),
            )
            .await?;
        }
    }
    Ok(answer)
}

async fn ask_once(path: &Path, request: Value) -> anyhow::Result<Value> {
    let path = path.to_path_buf();
    let answer = tokio::task::spawn_blocking(move || authority::ask(&path, &request))
        .await?
        .map_err(|e| match e.kind() {
            io::ErrorKind::PermissionDenied => anyhow::anyhow!(
                "This account may not reach Koi's local authority. Run it from an elevated \
                 (administrator) prompt"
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

pub(super) fn prompt(input: &mut impl BufRead, text: &str) -> anyhow::Result<Zeroizing<String>> {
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
    if let Some(held) = preview["held_back"].as_array().filter(|h| !h.is_empty()) {
        eprintln!("Held back, not admitted:");
        eprintln!("{}", serde_json::to_string_pretty(held)?);
    }
    if preview["prepared"].is_null() {
        anyhow::bail!("Nothing to sign: every waiting request was held back");
    }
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
    if let CertmeshSubcommand::InstallWebRoot {
        pin,
        staged,
        record,
        dns,
    } = command
    {
        let answer = install_web_root(pin, staged, record, dns)?;
        println!("{answer}");
        return Ok(());
    }
    if let CertmeshSubcommand::Leave { yes } = command {
        let meta = crate::help::get("certmesh leave")
            .ok_or_else(|| anyhow::anyhow!("internal: missing meta for 'certmesh leave'"))?;
        crate::help::confirm::gate_meta(meta, json_out, *yes)?;
    }
    let state = authority_path(data_dir);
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
            let mut roster = founding::first_roster(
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
            // The web branch (ADR-048 section 5): a root and a suffix
            // authority over the key the words derive, and this computer's
            // machine authority over the web key its service named.
            let point = |field: &str| -> anyhow::Result<Option<koi_certmesh::web::Point>> {
                match prepared[field].as_str() {
                    Some(_) => Ok(Some(
                        hex(field)?
                            .try_into()
                            .map_err(|_| anyhow::anyhow!("bad {field}"))?,
                    )),
                    None => Ok(None),
                }
            };
            let web_authority_key = koi_certmesh::web::found_first(
                &mut roster,
                &secret,
                point("web_key")?,
                point("renewal_key")?,
                now_ms,
            )
            .map_err(|e| anyhow::anyhow!("{e}"))?;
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
            let founded = ask(
                &state,
                json!({
                    "op": "found",
                    "genesis": STANDARD.encode(&frame),
                    "web_authority_key": STANDARD.encode(&*web_authority_key),
                }),
            )
            .await?;
            record_pin(data_dir, &founded)?;
            founded
        }
        CertmeshSubcommand::Join { string, name } => {
            let string = match string {
                Some(s) => Zeroizing::new(s.clone()),
                None => {
                    let mut line = Zeroizing::new(String::new());
                    eprint!("Join string: ");
                    io::stderr().flush()?;
                    input.read_line(&mut line)?;
                    Zeroizing::new(line.trim().to_owned())
                }
            };
            let name = name.clone().unwrap_or_else(founding::default_name);
            let joined = ask(
                &state,
                json!({"op": "join", "string": string.as_str(), "name": name}),
            )
            .await?;
            record_pin(data_dir, &joined)?;
            joined
        }
        CertmeshSubcommand::Window { command } => {
            let (window, prepare_only, security_key) = match command {
                CertmeshWindowCommand::Open {
                    hours,
                    cap,
                    name_address,
                    prepare_only,
                    security_key,
                } => (
                    json!({"action": "open", "minutes": hours.saturating_mul(60), "cap": cap,
                        "name_address": name_address}),
                    *prepare_only,
                    security_key.clone(),
                ),
                CertmeshWindowCommand::Close {
                    prepare_only,
                    security_key,
                } => (
                    json!({"action": "close"}),
                    *prepare_only,
                    security_key.clone(),
                ),
            };
            let preview = ask(
                &state,
                json!({"op": "prepare", "change": {"window": window}}),
            )
            .await?;
            if prepare_only {
                preview
            } else {
                confirm_and_approve(&state, &mut input, preview, security_key).await?
            }
        }
        CertmeshSubcommand::Invite { name, at } if name == "all" => {
            let status = ask(&state, json!({"op": "status"})).await?;
            if status["window"]["name_address"] != json!(true) {
                eprintln!(
                    "invite all opens a join window for every machine on this network. \
                     Each one that asks is admitted on its name and address, after you see \
                     the list: the weakest evidence."
                );
                let window = json!({"action": "open", "name_address": true});
                let preview = ask(
                    &state,
                    json!({"op": "prepare", "change": {"window": window}}),
                )
                .await?;
                confirm_and_approve(&state, &mut input, preview, None).await?;
            }
            let mut string = ask(&state, json!({"op": "join-string", "at": at})).await?;
            string["note"] = json!(
                "Give this string to the installer on every machine to add \
                 (koi install --join STRING). When they have asked, run `koi certmesh admit`: \
                 it shows each machine waiting, with its name and address, and one yes \
                 admits them all."
            );
            string
        }
        CertmeshSubcommand::Invite { name, at } => {
            ask(&state, json!({"op": "invite", "name": name, "at": at})).await?
        }
        CertmeshSubcommand::JoinString { at } => {
            ask(&state, json!({"op": "join-string", "at": at})).await?
        }
        CertmeshSubcommand::Admit {
            fingerprint,
            phrase,
            expect,
            prepare_only,
            security_key,
        } => {
            let expect: Vec<Value> = expect
                .iter()
                .map(|e| {
                    e.split_once('=')
                        .map(|(n, a)| json!({"name": n, "address": a}))
                        .ok_or_else(|| anyhow::anyhow!("Use --expect NAME=ADDRESS"))
                })
                .collect::<anyhow::Result<_>>()?;
            // After `invite all`, no evidence given means every machine shown.
            let everyone = fingerprint.is_empty() && phrase.is_empty() && expect.is_empty();
            let change = json!({"admit_waiting": {"fingerprints": fingerprint,
                "phrases": phrase, "expect": expect, "everyone": everyone}});
            let preview = ask(&state, json!({"op": "prepare", "change": change})).await?;
            if *prepare_only {
                preview
            } else {
                confirm_and_approve(&state, &mut input, preview, security_key.clone()).await?
            }
        }
        CertmeshSubcommand::Remove {
            names,
            preview,
            security_key,
        } => {
            let prepared = ask(
                &state,
                json!({"op": "prepare", "change": {"remove": names}}),
            )
            .await?;
            if *preview {
                prepared
            } else {
                if let Some(summary) = prepared["removal"]["summary"].as_str() {
                    eprintln!("{summary}");
                }
                confirm_and_approve(&state, &mut input, prepared, security_key.clone()).await?
            }
        }
        CertmeshSubcommand::Duty { command } => {
            let (duties, prepare_only, security_key) = match command {
                CertmeshDutyCommand::Suggest => {
                    let answer = ask(&state, json!({"op": "duties"})).await?;
                    print_answer(&answer, json_out)?;
                    return Ok(());
                }
                CertmeshDutyCommand::Assign {
                    name,
                    prepare_only,
                    security_key,
                } => (
                    json!([{"name": name, "keeper": true}]),
                    *prepare_only,
                    security_key,
                ),
                CertmeshDutyCommand::Release {
                    name,
                    prepare_only,
                    security_key,
                } => (
                    json!([{"name": name, "keeper": false}]),
                    *prepare_only,
                    security_key,
                ),
                CertmeshDutyCommand::Move {
                    from,
                    to,
                    prepare_only,
                    security_key,
                } => (
                    json!([{"name": to, "keeper": true}, {"name": from, "keeper": false}]),
                    *prepare_only,
                    security_key,
                ),
            };
            let preview = ask(
                &state,
                json!({"op": "prepare", "change": {"duties": duties}}),
            )
            .await?;
            if prepare_only {
                preview
            } else {
                confirm_and_approve(&state, &mut input, preview, security_key.clone()).await?
            }
        }
        CertmeshSubcommand::Grant { command } => match command {
            CertmeshGrantCommand::Add { name, operations } => {
                ask(
                    &state,
                    json!({"op": "grant", "name": name, "operations": operations}),
                )
                .await?
            }
            CertmeshGrantCommand::Remove { name, operations } => {
                ask(
                    &state,
                    json!({"op": "ungrant", "name": name, "operations": operations}),
                )
                .await?
            }
            CertmeshGrantCommand::List => ask(&state, json!({"op": "grants"})).await?,
        },
        CertmeshSubcommand::Ask { name, operation } => {
            ask(
                &state,
                json!({"op": "ask", "name": name, "operation": operation}),
            )
            .await?
        }
        CertmeshSubcommand::Attention => ask(&state, json!({"op": "attention"})).await?,
        CertmeshSubcommand::Recover(_)
        | CertmeshSubcommand::ReplaceWords { .. }
        | CertmeshSubcommand::Operator { .. }
        | CertmeshSubcommand::Standby { .. }
        | CertmeshSubcommand::Leave { .. } => {
            // Boxed, so `certmesh::run`'s own future stays small.
            Box::pin(super::certmesh_recovery::run(
                command, &state, data_dir, &mut input,
            ))
            .await?
        }
        CertmeshSubcommand::Web { command } => match command {
            CertmeshWebCommand::Status => ask(&state, json!({"op": "web"})).await?,
            CertmeshWebCommand::Files { dir, reload } => {
                let dir = std::path::absolute(dir)?;
                ask(
                    &state,
                    json!({"op": "web-files", "dir": dir, "reload": reload}),
                )
                .await?
            }
            CertmeshWebCommand::NoFiles => ask(&state, json!({"op": "web-files"})).await?,
            CertmeshWebCommand::Revocations => {
                ask(&state, json!({"op": "web-revocations"})).await?
            }
        },
        CertmeshSubcommand::Guest { command } => {
            let (change, prepare_only, security_key) = match command {
                CertmeshGuestCommand::List => {
                    let answer = ask(&state, json!({"op": "guests"})).await?;
                    print_answer(&answer, json_out)?;
                    return Ok(());
                }
                CertmeshGuestCommand::Binding { name } => {
                    let answer = ask(&state, json!({"op": "guest-binding", "name": name})).await?;
                    print_answer(&answer, json_out)?;
                    return Ok(());
                }
                CertmeshGuestCommand::Sign { name, csr, out } => {
                    let text = std::fs::read_to_string(csr)?;
                    let answer = ask(
                        &state,
                        json!({"op": "guest-sign", "name": name, "csr": text}),
                    )
                    .await?;
                    match out {
                        Some(out) => {
                            std::fs::write(out, answer["chain"].as_str().unwrap_or_default())?;
                            eprintln!("Wrote {}", out.display());
                        }
                        None => print!("{}", answer["chain"].as_str().unwrap_or_default()),
                    }
                    return Ok(());
                }
                CertmeshGuestCommand::Bundle { name, out } => {
                    let answer = ask(&state, json!({"op": "guest-bundle", "name": name})).await?;
                    std::fs::create_dir_all(out)?;
                    for (file, field) in [
                        ("chain.pem", "chain"),
                        ("root.pem", "root"),
                        ("key.pem", "key"),
                    ] {
                        let path = out.join(file);
                        let text = answer[field].as_str().unwrap_or_default();
                        if field == "key" {
                            koi_crypto::private::write_private(&path, text.as_bytes())?;
                        } else {
                            std::fs::write(&path, text)?;
                        }
                    }
                    eprintln!(
                        "{}\nWrote chain.pem, key.pem and root.pem to {}. Move key.pem to the \
                         appliance and delete it here.",
                        answer["label"].as_str().unwrap_or_default(),
                        out.display()
                    );
                    return Ok(());
                }
                CertmeshGuestCommand::Add {
                    name,
                    address,
                    route,
                    prepare_only,
                    security_key,
                } => {
                    let mut change =
                        json!({"guests": [{"name": name, "address": address, "route": route}]});
                    // Day zero: the first guest also gives the duties guests
                    // need, in the same approval, when no member holds them.
                    let listed = ask(&state, json!({"op": "guests"})).await?;
                    let mut roles = Vec::new();
                    let need_issuer = listed["guest_issuer"].is_null();
                    let need_lan = listed["lan_names"].as_array().is_none_or(Vec::is_empty);
                    if need_issuer || need_lan {
                        let holder = guest_duty_holder(&state).await?;
                        for (needed, duty) in
                            [(need_issuer, "guest-issuer"), (need_lan, "lan-names")]
                        {
                            if needed {
                                roles.push(json!({"name": holder, "duty": duty, "give": true}));
                            }
                        }
                        eprintln!(
                            "No member serves guests yet, so this approval also gives {holder} \
                             what they need: the guest-issuer duty (ACME for appliances) and the \
                             LAN-names duty (mesh names for devices without Koi). Move them \
                             later with `koi certmesh guest issuer` and `guest lan-names`."
                        );
                        change["roles"] = json!(roles);
                    }
                    let preview = ask(&state, json!({"op": "prepare", "change": change})).await?;
                    let answer = if *prepare_only {
                        preview
                    } else {
                        let approved =
                            confirm_and_approve(&state, &mut input, preview, security_key.clone())
                                .await?;
                        if route == "acme" {
                            guest_setup(&state, name, approved).await?
                        } else {
                            approved
                        }
                    };
                    print_answer(&answer, json_out)?;
                    return Ok(());
                }
                CertmeshGuestCommand::Remove {
                    name,
                    prepare_only,
                    security_key,
                } => (
                    json!({"remove_guests": [name]}),
                    *prepare_only,
                    security_key,
                ),
                CertmeshGuestCommand::Issuer {
                    name,
                    release,
                    prepare_only,
                    security_key,
                } => (
                    json!({"roles": [{"name": name, "duty": "guest-issuer", "give": !release}]}),
                    *prepare_only,
                    security_key,
                ),
                CertmeshGuestCommand::LanNames {
                    name,
                    release,
                    prepare_only,
                    security_key,
                } => (
                    json!({"roles": [{"name": name, "duty": "lan-names", "give": !release}]}),
                    *prepare_only,
                    security_key,
                ),
            };
            let preview = ask(&state, json!({"op": "prepare", "change": change})).await?;
            if prepare_only {
                preview
            } else {
                confirm_and_approve(&state, &mut input, preview, security_key.clone()).await?
            }
        }
        CertmeshSubcommand::ReplaceWebRoot => {
            let held = ask(&state, json!({"op": "proof"})).await?;
            let frames: Vec<Vec<u8>> = held["proof"]
                .as_array()
                .ok_or_else(|| anyhow::anyhow!("This computer holds no roster"))?
                .iter()
                .map(|f| STANDARD.decode(f.as_str().unwrap_or("")))
                .collect::<Result<_, _>>()?;
            let words = prompt(&mut input, "Words, separated by spaces: ")?;
            let secret = Secret::from_words(&words).map_err(|e| anyhow::anyhow!("{e}"))?;
            drop(words);
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_millis() as u64);
            let (frame, key) = koi_certmesh::web::replacement(&frames, &secret, now_ms)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            drop(secret);
            ask(
                &state,
                json!({
                    "op": "web-replace",
                    "frame": STANDARD.encode(&frame),
                    "web_authority_key": STANDARD.encode(&*key),
                }),
            )
            .await?
        }
        CertmeshSubcommand::InstallWebRoot { .. } => unreachable!("answered above"),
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
    print_answer(&answer, json_out)
}

/// Who takes the guest duties when no member holds them: a keeper other
/// than this computer (an always-on machine the operator chose), or this
/// computer when it is the only keeper.
async fn guest_duty_holder(state: &Path) -> anyhow::Result<String> {
    let duties = ask(state, json!({"op": "duties"})).await?;
    let keepers = duties["keepers"].as_array().cloned().unwrap_or_default();
    keepers
        .iter()
        .find(|k| k["this_machine"] != json!(true) && k["joined"] == json!(true))
        .or_else(|| keepers.iter().find(|k| k["this_machine"] == json!(true)))
        .or_else(|| keepers.first())
        .and_then(|k| k["name"].as_str())
        .map(str::to_owned)
        .ok_or_else(|| anyhow::anyhow!("This mesh lists no keeper to give the guest duties to"))
}

/// After an ACME guest is approved: the one-time binding and everything
/// the appliance needs, in one answer. The guest issuer may take a moment
/// to hold the new roster, so the binding is asked for again for a while.
async fn guest_setup(state: &Path, name: &str, approved: Value) -> anyhow::Result<Value> {
    let mut last = None;
    for _ in 0..15 {
        match ask(state, json!({"op": "guest-binding", "name": name})).await {
            Ok(binding) => {
                let listed = ask(state, json!({"op": "guests"})).await?;
                return Ok(json!({
                    "approved": approved,
                    "appliance": {
                        "import_root": binding["root"],
                        "acme_directory": binding["directory"],
                        "eab_key_id": binding["eab_kid"],
                        "eab_hmac_key": binding["eab_hmac_key"],
                        "common_name": listed["guests"].as_array().and_then(|g| {
                            g.iter().find(|g| g["name"] == json!(name)).map(|g| g["host"].clone())
                        }),
                        "resolver_forward": {
                            "domain": listed["suffix"],
                            "servers": listed["lan_names"],
                            "port": 53,
                        },
                        "revocations": binding["revocations"],
                        "binding_until_ms": binding["until_ms"],
                    },
                    "note": "Shown once. On the appliance: import the root, paste the ACME \
                             directory, the EAB key id and the EAB HMAC key into its ACME client \
                             with the common name, and forward the domain on its resolver to the \
                             servers listed. The binding admits one account, for this guest's \
                             name only, until it expires; `koi certmesh guest binding NAME` \
                             makes a new one.",
                }));
            }
            Err(e) => last = Some(e),
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    Err(anyhow::anyhow!(
        "Approved, but no binding yet: {}. Run `koi certmesh guest binding {name}` when the \
         guest issuer holds the new roster",
        last.map_or_else(String::new, |e| e.to_string())
    ))
}

fn print_answer(answer: &Value, json_out: bool) -> anyhow::Result<()> {
    if json_out {
        println!("{answer}");
    } else {
        println!("{}", serde_json::to_string_pretty(answer)?);
    }
    Ok(())
}

/// `koi install --join`: once the service answers on its local authority,
/// asks to join with the string the installer was given.
pub async fn join_after_install(
    string: &str,
    data_dir: &Path,
    json_out: bool,
) -> anyhow::Result<()> {
    let state = authority_path(data_dir);
    let started = std::time::Instant::now();
    loop {
        match ask_once(&state, json!({"op": "status"})).await {
            Ok(_) => break,
            Err(e) if started.elapsed() > std::time::Duration::from_secs(60) => {
                anyhow::bail!(
                    "Koi is installed, but its Certmesh did not answer within a minute ({e}). \
                     Join later with `koi certmesh join`"
                );
            }
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(500)).await,
        }
    }
    let name = founding::default_name();
    let joined = ask(
        &state,
        json!({"op": "join", "string": string, "name": name}),
    )
    .await?;
    record_pin(data_dir, &joined)?;
    if json_out {
        println!("{joined}");
    } else {
        println!("{}", serde_json::to_string_pretty(&joined)?);
    }
    Ok(())
}

/// The machine service's data folder, whose founding records the pin for
/// the web-root step.
pub(super) const MACHINE_DATA_DIR: &str = "/var/lib/koi";
/// Where root records the pin (row 0.10 candidate).
pub(super) const PIN_FILE: &str = "/etc/koi/certmesh.pin";

/// On Linux, as root, for the machine service: records the pin of the mesh
/// this machine founded or asked to join in a root-owned file, the only pin
/// the web-root step trusts. A compromised Koi account cannot change it.
pub(super) fn record_pin(data_dir: &Path, founded: &Value) -> anyhow::Result<()> {
    if !cfg!(target_os = "linux")
        || data_dir != Path::new(MACHINE_DATA_DIR)
        || koi_crypto::private::process_account().id != "0"
    {
        return Ok(());
    }
    let pin = founded["pin"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("The answer named no pin"))?;
    let path = Path::new(PIN_FILE);
    if let Some(folder) = path.parent() {
        std::fs::create_dir_all(folder)?;
    }
    std::fs::write(path, format!("{pin}\n"))?;
    Ok(())
}

/// Refuses a file or its folder that an account other than root owns or
/// may write.
#[cfg(unix)]
fn root_only(path: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::MetadataExt as _;
    let folder = path.parent().unwrap_or(Path::new("/"));
    for p in [folder, path] {
        let m = std::fs::symlink_metadata(p)?;
        if m.uid() != 0 || m.mode() & 0o022 != 0 || m.file_type().is_symlink() {
            anyhow::bail!(
                "{} is not kept by root alone (owner uid {}, mode {:o}); nothing was installed",
                p.display(),
                m.uid(),
                m.mode() & 0o7777
            );
        }
    }
    Ok(())
}

/// Row 0.10, Linux candidate, and Phase 7: the root-owned step that
/// installs the web root Koi staged, only if the proof verifies from the
/// pin root recorded at founding (`koi_certmesh::web_root`) and its roster
/// is no older than the one behind the root installed before, so a
/// replayed proof cannot bring a retired root back. Anything else is
/// refused and nothing changes. With the root it sets what row 0.1 found
/// the browsers need (their enterprise policies), refuses the authorities
/// the verified roster revokes (row 0.2: Chromium's policy; the system
/// store has no distrust), and sets the name rule row 0.7 found (a link of
/// Koi's own whose DNS server is Koi's, for the suffix only). With nothing
/// staged (leaving), all of it is removed; the record keeps the roster it
/// came from and what it refused.
#[cfg(unix)]
fn install_web_root(pin: &Path, staged: &Path, record: &Path, dns: &str) -> anyhow::Result<Value> {
    use koi_trust::{browser_policy, system_root};
    if koi_crypto::private::process_account().id != "0" {
        anyhow::bail!("Only root installs the web root");
    }
    let _one = root_step_lock(record)?;
    let before = if record.exists() {
        root_only(record)?;
        Some(
            koi_certmesh::web_root::Record::parse(&std::fs::read(record)?)
                .map_err(|e| anyhow::anyhow!("{}: {e}", record.display()))?,
        )
    } else {
        None
    };
    let policies = browser_policy::PolicyPaths::default();
    // Koi's account writes this file: follow no link, never wait on a pipe,
    // take only a regular file, and read no more than a proof can be.
    let opened = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(staged)
    };
    let staged_bytes = match opened {
        Ok(file) => {
            if !file.metadata()?.is_file() {
                anyhow::bail!(
                    "The staged root was refused ({} is not a regular file); nothing was installed",
                    staged.display()
                );
            }
            let mut bytes = Vec::new();
            io::Read::read_to_end(
                &mut io::Read::take(file, koi_certmesh::web_root::MAX_STAGED_BYTES as u64 + 1),
                &mut bytes,
            )?;
            Some(bytes)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    let Some(staged_bytes) = staged_bytes else {
        let Some(mut before) = before else {
            return Ok(json!({"web_root": "none"}));
        };
        let mut answer = json!({"web_root": "none"});
        if let Some(root) = before.root.take() {
            answer["fingerprint"] = json!(system_root::fingerprint_hex(&root)?);
            system_root::uninstall(&root)?;
            answer["web_root"] = json!("removed");
        }
        answer["browsers"] = json!(browser_policy::apply(&policies, None, &[])?);
        if before.suffix.take().is_some() {
            answer["name_rule"] = json!(name_rule(None, dns));
        }
        std::fs::write(record, before.to_bytes())?;
        return Ok(answer);
    };
    root_only(pin)?;
    let text = std::fs::read_to_string(pin)?;
    let pin: doc::Hash = (0..64)
        .step_by(2)
        .map(|i| u8::from_str_radix(text.trim().get(i..i + 2).unwrap_or("zz"), 16))
        .collect::<Result<Vec<u8>, _>>()
        .ok()
        .filter(|_| text.trim().len() == 64)
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| anyhow::anyhow!("{} holds no pin", PIN_FILE))?;
    let allowed = koi_certmesh::web_root::web_root_of_staged(&pin, &staged_bytes)
        .map_err(|e| anyhow::anyhow!("The staged root was refused ({e}); nothing was installed"))?;
    if before.as_ref().is_some_and(|b| allowed.at < b.at) {
        anyhow::bail!(
            "The staged root was refused (its roster is older than the installed root's); \
             nothing was installed"
        );
    }
    let root = allowed.root.as_slice();
    let fingerprint = system_root::fingerprint_hex(root)?;
    let mut answer = json!({"fingerprint": fingerprint});
    let old_root = before.as_ref().and_then(|b| b.root.clone());
    if old_root.as_deref() == Some(root) && system_root::is_installed(root)? {
        answer["web_root"] = json!("unchanged");
    } else {
        system_root::install(root, "koi-certmesh-web-root")?;
        if let Some(old) = old_root.filter(|o| o.as_slice() != root) {
            system_root::uninstall(&old)?;
        }
        answer["web_root"] = json!("installed");
    }
    // What was refused once stays refused under the same root.
    let mut distrusted: Vec<Vec<u8>> = before
        .as_ref()
        .filter(|b| b.root.as_deref() == Some(root))
        .map(|b| b.distrusted.clone())
        .unwrap_or_default();
    for d in allowed.distrusted {
        if !distrusted.contains(&d) {
            distrusted.push(d);
        }
    }
    distrusted.truncate(koi_certmesh::web::MAX_SEEN);
    answer["browsers"] = json!(browser_policy::apply(&policies, Some(root), &distrusted)?);
    answer["distrusted"] = json!(distrusted.len());
    answer["name_rule"] = json!(name_rule(Some(&allowed.suffix), dns));
    let value = koi_certmesh::web_root::Record {
        at: allowed.at,
        root: Some(root.to_vec()),
        suffix: Some(allowed.suffix),
        distrusted,
    };
    std::fs::write(record, value.to_bytes())?;
    Ok(answer)
}

/// Row 0.7, Linux half: systemd-resolved sends names under the suffix, and
/// only those, to Koi's DNS through a link of Koi's own (a veth pair: a
/// dummy link was refused in the trial). `None` removes the link. Returns
/// what happened; a host without systemd-resolved gets no rule.
#[cfg(unix)]
fn name_rule(suffix: Option<&str>, dns: &str) -> String {
    use std::process::Command;
    const LINK: &str = "koi0";
    const NAME_RULE_ADDRESS: &str = "169.254.53.53";
    let run = |program: &str, args: &[&str]| -> Result<(), String> {
        match Command::new(program).args(args).output() {
            Ok(o) if o.status.success() => Ok(()),
            Ok(o) => Err(format!(
                "{program} {}: {}",
                args.join(" "),
                String::from_utf8_lossy(&o.stderr).trim()
            )),
            Err(e) => Err(format!("{program}: {e}")),
        }
    };
    let exists = Path::new("/sys/class/net").join(LINK).exists();
    let Some(suffix) = suffix else {
        return match exists.then(|| run("ip", &["link", "del", LINK])) {
            Some(Err(e)) => e,
            Some(Ok(())) => "removed".into(),
            None => "none".into(),
        };
    };
    // The suffix comes from a verified roster, whose format allows only
    // DNS labels; checked again because it becomes an argument.
    if suffix.is_empty()
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return "refused: not a DNS suffix".into();
    }
    let steps = || -> Result<(), String> {
        if !exists {
            run(
                "ip",
                &["link", "add", LINK, "type", "veth", "peer", "name", "koi0p"],
            )?;
        }
        run("ip", &["link", "set", LINK, "up"])?;
        run("ip", &["link", "set", "koi0p", "up"])?;
        // resolved gives a link a DNS scope only once it has an address of
        // global scope (the trial for row 0.7 found the same): one IPv4
        // link-local address, alone, with no route beyond itself.
        let has = Command::new("ip")
            .args(["-4", "addr", "show", "dev", LINK])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains(NAME_RULE_ADDRESS))
            .unwrap_or(false);
        if !has {
            run(
                "ip",
                &[
                    "addr",
                    "add",
                    &format!("{NAME_RULE_ADDRESS}/32"),
                    "dev",
                    LINK,
                    "noprefixroute",
                ],
            )?;
        }
        run("resolvectl", &["llmnr", LINK, "no"])?;
        run("resolvectl", &["mdns", LINK, "no"])?;
        run("resolvectl", &["dns", LINK, dns])?;
        run("resolvectl", &["domain", LINK, &format!("~{suffix}")])?;
        run("resolvectl", &["default-route", LINK, "false"])?;
        Ok(())
    };
    match steps() {
        Ok(()) => format!("~{suffix} -> {dns}"),
        Err(e) => e,
    }
}

/// One root step at a time: leaving runs it while the path unit may run it
/// for the proof leaving unstaged. Held until the returned file closes.
#[cfg(unix)]
fn root_step_lock(record: &Path) -> anyhow::Result<Option<std::fs::File>> {
    use std::os::unix::fs::OpenOptionsExt as _;
    use std::os::unix::io::AsRawFd as _;
    let Some(folder) = record.parent().filter(|f| f.is_dir()) else {
        return Ok(None);
    };
    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(folder.join("certmesh-web-root.lock"))?;
    // SAFETY: flock on a descriptor this function owns.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(Some(file))
}

/// Where root records the web root it installed (the default of
/// `install-web-root --record`).
#[cfg(unix)]
const WEB_ROOT_RECORD: &str = "/etc/koi/certmesh-web-root.json";

/// Leaving, as root: removes the web root installed at join from the trust
/// store, the browsers' policies, the name rule, and the record of it.
#[cfg(unix)]
pub(super) fn remove_web_root() -> anyhow::Result<Value> {
    use koi_trust::{browser_policy, system_root};
    let record = Path::new(WEB_ROOT_RECORD);
    let _one = root_step_lock(record)?;
    if !record.exists() {
        return Ok(json!({"web_root": "none", "name_rule": name_rule(None, "")}));
    }
    root_only(record)?;
    let read = koi_certmesh::web_root::Record::parse(&std::fs::read(record)?)
        .map_err(|e| anyhow::anyhow!("{}: {e}", record.display()))?;
    let mut removed = json!({"web_root": "none"});
    if let Some(root) = read.root {
        let fingerprint = system_root::fingerprint_hex(&root)?;
        system_root::uninstall(&root)?;
        removed["web_root"] = json!({"removed": fingerprint});
    }
    removed["browsers"] = json!(browser_policy::apply(
        &browser_policy::PolicyPaths::default(),
        None,
        &[]
    )?);
    removed["name_rule"] = json!(name_rule(None, ""));
    std::fs::remove_file(record)?;
    Ok(removed)
}

#[cfg(not(unix))]
pub(super) fn remove_web_root() -> anyhow::Result<Value> {
    Ok(json!("none"))
}

#[cfg(not(unix))]
fn install_web_root(
    _pin: &Path,
    _staged: &Path,
    _record: &Path,
    _dns: &str,
) -> anyhow::Result<Value> {
    anyhow::bail!("The web-root step is the Linux candidate; Windows is row 0.10's workflow")
}

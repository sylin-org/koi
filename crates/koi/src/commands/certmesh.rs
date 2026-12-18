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
    CertmeshCodeCommand, CertmeshDutyCommand, CertmeshGrantCommand, CertmeshSubcommand,
    CertmeshWindowCommand,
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
    } = command
    {
        let answer = install_web_root(pin, staged, record)?;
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
            let founded = ask(
                &state,
                json!({"op": "found", "genesis": STANDARD.encode(&frame)}),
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
            let change = json!({"admit_waiting": {"fingerprints": fingerprint,
                "phrases": phrase, "expect": expect}});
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

/// Row 0.10, Linux candidate: the root-owned step that installs the web
/// root Koi staged, only if the proof verifies from the pin root recorded
/// at founding (`koi_certmesh::web_root`) and its roster is no older than
/// the one behind the root installed before, so a replayed proof cannot
/// bring a retired root back. Anything else is refused and nothing
/// changes. With nothing staged, the root installed before is removed; the
/// record keeps the roster it came from.
#[cfg(unix)]
fn install_web_root(pin: &Path, staged: &Path, record: &Path) -> anyhow::Result<Value> {
    use koi_trust::system_root;
    if koi_crypto::private::process_account().id != "0" {
        anyhow::bail!("Only root installs the web root");
    }
    // The record: the newest roster a root came from, and the root
    // installed now, if any.
    let (seen, before) = if record.exists() {
        root_only(record)?;
        let read = koi_certmesh::web_root::Record::parse(&std::fs::read(record)?)
            .map_err(|e| anyhow::anyhow!("{}: {e}", record.display()))?;
        (Some(read.at), read.root)
    } else {
        (None, None)
    };
    let write_record = |at: (u64, u64), root: Option<&[u8]>| -> anyhow::Result<()> {
        let value = koi_certmesh::web_root::Record {
            at,
            root: root.map(<[u8]>::to_vec),
        };
        std::fs::write(record, value.to_bytes())?;
        Ok(())
    };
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
        if let (Some(at), Some(before)) = (seen, before) {
            let fingerprint = system_root::fingerprint_hex(&before)?;
            system_root::uninstall(&before)?;
            write_record(at, None)?;
            return Ok(json!({"web_root": "removed", "fingerprint": fingerprint}));
        }
        return Ok(json!({"web_root": "none"}));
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
    if seen.is_some_and(|at| allowed.at < at) {
        anyhow::bail!(
            "The staged root was refused (its roster is older than the installed root's); \
             nothing was installed"
        );
    }
    let root = allowed.root.as_slice();
    let fingerprint = system_root::fingerprint_hex(root)?;
    let before_fingerprint = before
        .as_deref()
        .map(system_root::fingerprint_hex)
        .transpose()?;
    if before_fingerprint.as_deref() == Some(fingerprint.as_str())
        && system_root::is_installed(root)?
    {
        write_record(allowed.at, Some(root))?;
        return Ok(json!({"web_root": "unchanged", "fingerprint": fingerprint}));
    }
    system_root::install(root, "koi-certmesh-web-root")?;
    if let Some(before) =
        before.filter(|_| before_fingerprint.as_deref() != Some(fingerprint.as_str()))
    {
        system_root::uninstall(&before)?;
    }
    write_record(allowed.at, Some(root))?;
    Ok(json!({"web_root": "installed", "fingerprint": fingerprint}))
}

/// Where root records the web root it installed (the default of
/// `install-web-root --record`).
#[cfg(unix)]
const WEB_ROOT_RECORD: &str = "/etc/koi/certmesh-web-root.json";

/// Leaving, as root: removes the web root installed at join from the trust
/// store, and the record of it.
#[cfg(unix)]
pub(super) fn remove_web_root() -> anyhow::Result<Value> {
    use koi_trust::system_root;
    let record = Path::new(WEB_ROOT_RECORD);
    if !record.exists() {
        return Ok(json!("none"));
    }
    root_only(record)?;
    let read = koi_certmesh::web_root::Record::parse(&std::fs::read(record)?)
        .map_err(|e| anyhow::anyhow!("{}: {e}", record.display()))?;
    let removed = match read.root {
        Some(root) => {
            let fingerprint = system_root::fingerprint_hex(&root)?;
            system_root::uninstall(&root)?;
            json!({"removed": fingerprint})
        }
        None => json!("none"),
    };
    std::fs::remove_file(record)?;
    Ok(removed)
}

#[cfg(not(unix))]
pub(super) fn remove_web_root() -> anyhow::Result<Value> {
    Ok(json!("none"))
}

#[cfg(not(unix))]
fn install_web_root(_pin: &Path, _staged: &Path, _record: &Path) -> anyhow::Result<Value> {
    anyhow::bail!("The web-root step is the Linux candidate; Windows is row 0.10's workflow")
}

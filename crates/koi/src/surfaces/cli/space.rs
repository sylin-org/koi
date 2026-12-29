use koi_wire::{KoiClient, client::space::CreateSpace};
use std::{io::Write, net::SocketAddr, path::PathBuf};

#[derive(clap::Subcommand, Debug)]
pub enum Action {
    Status,
    /// Found a space. Keep the recovery words offline.
    Create {
        name: String,
        #[arg(long, default_value = "internal")]
        suffix: String,
        #[arg(long)]
        machine_name: Option<String>,
        #[arg(long)]
        save_recovery_words: Option<PathBuf>,
        #[arg(long)]
        yes: bool,
    },
    /// Forget this local identity and retire its machine integration. Stop the service first.
    Leave {
        /// The machine service data directory, as passed to koi serve.
        #[arg(long)]
        data_dir: PathBuf,
        /// Apply locally. Also remove the old key on a keeper.
        #[arg(long)]
        apply: bool,
    },
    /// Permanently retire this local copy of the space, including keeper and operator keys.
    /// Stop the service first. Preview locally on every member before applying.
    Teardown {
        #[arg(long)]
        data_dir: PathBuf,
        /// Full space pin from the offline preview. Required with --apply.
        #[arg(long, required_if_eq("apply", "true"))]
        expect_pin: Option<String>,
        #[arg(long)]
        apply: bool,
    },
    TrustNetwork,
    Eligible,
    Admit {
        #[arg(required_unless_present = "all", conflicts_with = "all")]
        targets: Vec<SocketAddr>,
        #[arg(long)]
        all: bool,
        #[arg(long)]
        keeper_hint: Vec<String>,
    },
    Invite,
    Join {
        join_string: String,
    },
    Accept {
        offer_id: Option<String>,
    },
    Ignore {
        offer_id: Option<String>,
    },
    Peers,
    Promote {
        name_or_key_id: String,
    },
    Demote {
        name_or_key_id: String,
    },
    /// Preview removal unless --apply is explicit.
    Remove {
        name_or_key_id: String,
        #[arg(long)]
        apply: bool,
    },
    Recover {
        #[arg(long)]
        words_file: PathBuf,
        /// Issue a new recovery sheet and permanently retire the previous words.
        #[arg(long)]
        rotate_recovery: bool,
    },
}

fn resolve<'a>(peers: &'a [koi_wire::MeshPeerRow], key: &str) -> Result<&'a str, &'static str> {
    let mut matches = peers
        .iter()
        .filter(|p| p.machine_name.eq_ignore_ascii_case(key) || p.machine_key_id == key);
    let p = matches.next().ok_or("no matching member")?;
    if matches.next().is_some() {
        return Err("ambiguous member, specify its full key ID");
    }
    Ok(&p.machine_key_id)
}

pub(super) async fn run(
    c: KoiClient,
    action: Action,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    use Action::*;
    let value = match &action {
        Status => c.space_status().await?,
        Leave { data_dir, apply }
        | Teardown {
            data_dir, apply, ..
        } => {
            use crate::{certmesh::CertmeshNode, kernel::persist::StateDir, platform};
            if !platform::is_process_elevated() || !data_dir.is_absolute() || !data_dir.is_dir() {
                return Err(
                    "Use an elevated account and the existing absolute machine data directory"
                        .into(),
                );
            }
            let mut dir = StateDir::open(data_dir)?;
            let _lock = dir.lock_membership()?;
            if let Some(key) =
                platform::seal::open(dir.root(), false, || CertmeshNode::check_unsealed(&dir))?
            {
                dir = dir.with_journal_key(key);
            }
            let result = if let Teardown { expect_pin, .. } = &action {
                let pin = CertmeshNode::teardown_offline(&dir, *apply, expect_pin.as_deref())?;
                serde_json::json!({"applied":apply,"scope":"local machine","pin":pin,
                    "action":"Permanently delete the local identity, roster, LAN approvals and all space keys, including operator and keeper keys. Retire managed DNS and trust. Other members must be torn down separately."})
            } else {
                CertmeshNode::leave_offline(&dir, *apply)?;
                serde_json::json!({"applied":apply,"scope":"local machine","action":"Forget the local Certmesh identity and remove managed machine DNS and trust. Remove the old key on a keeper before rejoining."})
            };
            if *apply {
                platform::departure::reconcile(&dir.path("certs"), None)?;
            }
            result
        }
        Create {
            name,
            suffix,
            machine_name,
            save_recovery_words,
            yes,
        } => {
            if !yes {
                eprint!("Create {name} (.{suffix}) and receive private recovery words? Type yes: ");
                let mut answer = String::new();
                std::io::stdin().read_line(&mut answer)?;
                if answer.trim() != "yes" {
                    return Err("creation cancelled".into());
                }
            }
            let file = save_recovery_words
                .as_ref()
                .map(|p| {
                    let mut opts = std::fs::OpenOptions::new();
                    opts.write(true).create_new(true);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        opts.mode(0o600);
                    }
                    opts.open(p)
                })
                .transpose()?;
            let mut created = c
                .space_create(&CreateSpace {
                    name,
                    suffix,
                    machine_name: machine_name.as_deref(),
                })
                .await?;
            if let Some(mut file) = file {
                if let Err(e) = writeln!(file, "{}", created.recovery_words.join(" "))
                    .and_then(|_| file.sync_all())
                {
                    eprintln!(
                        "Cannot save the recovery sheet ({e}). Save the following output securely."
                    );
                } else {
                    created.recovery_words.clear()
                }
            }
            serde_json::to_value(created)?
        }
        TrustNetwork => c.space_trust_network().await?,
        Eligible => serde_json::to_value(c.space_eligible().await?)?,
        Admit {
            targets,
            all,
            keeper_hint,
        } => {
            let targets = if *all {
                c.space_eligible()
                    .await?
                    .eligible
                    .into_iter()
                    .map(|p| p.peer_addr)
                    .collect()
            } else {
                targets.clone()
            };
            c.space_admit(&targets, keeper_hint).await?
        }
        Invite => c.space_invite().await?,
        Join { join_string } => c.space_join(join_string).await?,
        Accept { offer_id } | Ignore { offer_id } => {
            let id = match offer_id {
                Some(id) => id.clone(),
                None => match &c.space_eligible().await?.incoming_invites[..] {
                    [offer] => offer.offer_id.clone(),
                    _ => return Err("specify one offer ID from koi space eligible".into()),
                },
            };
            c.space_respond(&id, matches!(action, Accept { .. }))
                .await?
        }
        Peers => serde_json::to_value(c.mesh_peers("koi").await?)?,
        Promote { name_or_key_id } | Demote { name_or_key_id } | Remove { name_or_key_id, .. } => {
            let peers = c.mesh_peers("koi").await?;
            if peers.roster_stale {
                return Err("stale roster, sync before changing membership".into());
            }
            let key = resolve(&peers.peers, name_or_key_id)?;
            if let Remove { apply, .. } = action {
                c.space_remove(key, apply).await?
            } else {
                c.space_duties(key, matches!(action, Promote { .. }))
                    .await?
            }
        }
        Recover {
            words_file,
            rotate_recovery,
        } => {
            c.space_recover_with_rotation(
                std::fs::read_to_string(words_file)?.trim(),
                *rotate_recovery,
            )
            .await?
        }
    };
    if json {
        println!("{value}")
    } else {
        println!("{}", serde_json::to_string_pretty(&value)?)
    }
    Ok(())
}

#[test]
fn npm_examples_parse() {
    use clap::Parser;
    let readme = include_str!("../../../../../packaging/npm/README.md");
    for line in readme.lines() {
        for example in line.split(char::from(96)).skip(1).step_by(2).chain([line
            .split('#')
            .next()
            .unwrap()
            .trim()])
        {
            let example = example.strip_prefix("npx @sylin-org/").unwrap_or(example);
            if example.starts_with("koi ")
                && !example.starts_with("koi =")
                && let Err(e) = super::Cli::try_parse_from(example.split_whitespace())
            {
                assert!(
                    matches!(
                        e.kind(),
                        clap::error::ErrorKind::DisplayVersion
                            | clap::error::ErrorKind::DisplayHelp
                    ),
                    "{example}: {e}"
                );
            }
        }
    }
}

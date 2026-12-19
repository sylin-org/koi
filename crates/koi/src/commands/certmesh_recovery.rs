//! `koi certmesh recover`, `replace-words`, `operator`, `standby` and
//! `leave` (plan Phase 6). The words, and a standby's passphrase, are typed
//! here and never reach the service or leave this computer: this command
//! finds the members with a throwaway key, through knocks
//! (`koi_certmesh::recovery`), builds and signs the roster that starts the
//! next epoch, gives it to the service, delivers it to every member it
//! found, and reports. A key signs anything only after a member shows it a
//! chain that holds a roster that key signed.

use std::io::{self, BufRead, Write};
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use koi_certmesh::document::{
    self as doc, Duties, Evidence, KeyId, Member, Mode, OperatorKey, PublicKey, RecoveryKey,
    RecoveryRole, Role, Roster,
};
use koi_certmesh::recovery::{self, Change, Gathered, Holder, Recoverer};
use koi_certmesh::{founding, standby, words::Secret};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use super::certmesh::{ask, prompt, record_pin};
use crate::cli::{
    CertmeshOperatorCommand, CertmeshRecoverArgs, CertmeshStandbyCommand, CertmeshSubcommand,
};

/// How long each member may take to answer.
const LIMIT: Duration = Duration::from_secs(10);
const DAY_MS: u64 = 24 * 60 * 60 * 1000;

fn unhex(s: &str) -> anyhow::Result<Vec<u8>> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2).unwrap_or("zz"), 16))
        .collect::<Result<_, _>>()
        .map_err(|_| anyhow::anyhow!("not hex: {s}"))
}

/// The keys the local service gathered for a new web root (`web_gather`):
/// `field` maps machine key ids to web or renewal key points, both hex.
fn gathered(
    prepared: &Value,
    field: &str,
) -> anyhow::Result<std::collections::BTreeMap<KeyId, koi_certmesh::web::Point>> {
    let mut keys = std::collections::BTreeMap::new();
    for (k, p) in prepared[field].as_object().into_iter().flatten() {
        let point = unhex(p.as_str().unwrap_or(""))?
            .try_into()
            .map_err(|_| anyhow::anyhow!("bad {field}"))?;
        keys.insert(key_id(k)?, point);
    }
    Ok(keys)
}

fn key_id(s: &str) -> anyhow::Result<KeyId> {
    unhex(s)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("not a key id: {s}"))
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// `YYYY-MM-DD` (the end of that day) or `YYYY-MM-DDTHH:MM[:SS]`, UTC, in
/// ms since 1970.
fn since_ms(text: &str) -> anyhow::Result<u64> {
    let bad = || anyhow::anyhow!("--since takes YYYY-MM-DD or YYYY-MM-DDTHH:MM (UTC)");
    let text = text.trim_end_matches('Z');
    let (date, time) = match text.split_once('T') {
        Some((d, t)) => (d, Some(t)),
        None => (text, None),
    };
    let num =
        |s: Option<&str>| -> anyhow::Result<i64> { s.ok_or_else(bad)?.parse().map_err(|_| bad()) };
    let mut parts = date.split('-');
    let (y, m, d) = (num(parts.next())?, num(parts.next())?, num(parts.next())?);
    if parts.next().is_some() || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return Err(bad());
    }
    // Days from 1970-01-01 (Howard Hinnant's days_from_civil).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let days = era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468;
    let day_start = u64::try_from(days).map_err(|_| bad())? * DAY_MS;
    let Some(time) = time else {
        return Ok(day_start + DAY_MS - 1);
    };
    let mut parts = time.split(':');
    let (h, min) = (num(parts.next())?, num(parts.next())?);
    let sec = match parts.next() {
        Some(s) => num(Some(s))?,
        None => 0,
    };
    if parts.next().is_some()
        || !(0..24).contains(&h)
        || !(0..60).contains(&min)
        || !(0..60).contains(&sec)
    {
        return Err(bad());
    }
    Ok(day_start + ((h * 3600 + min * 60 + sec) as u64) * 1000)
}

/// The words, typed.
fn read_words(input: &mut impl BufRead, what: &str) -> anyhow::Result<Secret> {
    let typed = prompt(input, &format!("{what} (24, separated by spaces): "))?;
    Secret::from_words(&typed).map_err(|e| anyhow::anyhow!("{e}. Nothing was signed"))
}

/// The addresses to ask: what the service knows, and `--at`.
fn addresses(prepared: &Value, at: &[String]) -> anyhow::Result<Vec<SocketAddr>> {
    let mut out: Vec<SocketAddr> = prepared["addresses"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|a| a.as_str()?.parse().ok())
        .collect();
    for a in at {
        out.push(
            a.parse()
                .map_err(|_| anyhow::anyhow!("--at must be an address and port: {a}"))?,
        );
    }
    out.sort();
    out.dedup();
    if out.is_empty() {
        anyhow::bail!(
            "No member's address is known here and none was heard over mDNS: pass --at with a \
             member's address and peer port. Nothing was signed"
        );
    }
    Ok(out)
}

/// Finds the mesh: asks every address, keeps only chains these keys may
/// trust, and warns when fewer than half of the listed members answered.
async fn find(
    input: &mut impl BufRead,
    holders: &[Holder<'_>],
    pin: Option<doc::Hash>,
    at: &[SocketAddr],
) -> anyhow::Result<Gathered> {
    let ids: Vec<KeyId> = holders
        .iter()
        .filter_map(|h| {
            use aws_lc_rs::signature::KeyPair as _;
            PublicKey::from_slice(h.key.public_key().as_ref())
                .ok()
                .map(|p| p.id())
        })
        .collect();
    let shown = Recoverer::new()?.ask_all(at, holders, None, LIMIT).await;
    let g = recovery::gather(&ids, pin, &shown).map_err(|e| anyhow::anyhow!("{e}"))?;
    let (listed, answered) = g.answered();
    eprintln!("{answered} of the {listed} listed members answered.");
    if g.few_answered() {
        let typed = prompt(
            input,
            "Fewer than half of the listed members answered, so the newest roster may not be \
             here. Type few to go on anyway: ",
        )?;
        if typed.as_str() != "few" {
            anyhow::bail!("Not confirmed. Nothing was signed");
        }
    }
    Ok(g)
}

fn name_of(roster: &Roster, key: &KeyId) -> String {
    roster
        .member(key)
        .map_or_else(|| doc::hex(&key[..8]), |m| m.name.clone())
}

/// What changed from `since` to `now`, in words.
fn changes(since: &Roster, now: &Roster) -> Vec<String> {
    let mut out = Vec::new();
    for m in &since.members {
        if now.member(&m.key).is_none() {
            out.push(format!("{} is no longer listed", m.name));
        }
    }
    for m in &now.members {
        if since.member(&m.key).is_none() {
            out.push(format!("{} was added", m.name));
        }
    }
    let names = |r: &Roster| -> Vec<String> {
        r.authority
            .operators
            .iter()
            .map(|o| o.name.clone())
            .collect()
    };
    if names(since) != names(now) {
        out.push(format!(
            "the operator computers were {:?} and are now {:?}",
            names(since),
            names(now)
        ));
    }
    if since.mode != now.mode {
        out.push("the mode changed".into());
    }
    out
}

/// One step of the history in words: changes to members, then the rest.
fn describe(prev: &Roster, cur: &Roster) -> (Vec<String>, Vec<String>) {
    let mut members = Vec::new();
    let mut other = Vec::new();
    let removed: Vec<&str> = prev
        .members
        .iter()
        .filter(|m| cur.member(&m.key).is_none())
        .map(|m| m.name.as_str())
        .collect();
    if !removed.is_empty() {
        members.push(format!("removed {}", removed.join(", ")));
    }
    let added: Vec<&str> = cur
        .members
        .iter()
        .filter(|m| prev.member(&m.key).is_none())
        .map(|m| m.name.as_str())
        .collect();
    if !added.is_empty() {
        members.push(format!("added {}", added.join(", ")));
    }
    for m in &cur.members {
        if prev.member(&m.key).is_some_and(|p| p.duties != m.duties) {
            other.push(format!("changed {}'s duties", m.name));
        }
    }
    if prev.join != cur.join {
        other.push(match cur.join {
            Some(_) => "opened the join window".into(),
            None => "closed the join window".into(),
        });
    }
    let guests = |r: &Roster| -> Vec<String> { r.guests.iter().map(|g| g.name.clone()).collect() };
    let (pg, cg) = (guests(prev), guests(cur));
    let gone: Vec<&str> = pg
        .iter()
        .filter(|n| !cg.contains(n))
        .map(String::as_str)
        .collect();
    let new: Vec<&str> = cg
        .iter()
        .filter(|n| !pg.contains(n))
        .map(String::as_str)
        .collect();
    if !new.is_empty() {
        other.push(format!("added guest {}", new.join(", ")));
    }
    if !gone.is_empty() {
        other.push(format!("removed guest {}", gone.join(", ")));
    }
    let operators = |r: &Roster| -> Vec<String> {
        r.authority
            .operators
            .iter()
            .map(|o| o.name.clone())
            .collect()
    };
    if operators(prev) != operators(cur) {
        other.push(format!(
            "operator computers became {}",
            operators(cur).join(", ")
        ));
    }
    if prev.mode != cur.mode {
        other.push("changed the mode".into());
    }
    (members, other)
}

/// Which computer signed a roster: an operator computer by name, or the
/// words, as the roster or the one before it lists the key.
fn signed_by(prev: Option<&Roster>, cur: &Roster, signer: &KeyId) -> String {
    for r in prev.into_iter().chain([cur]) {
        if let Some(o) = r.authority.operators.iter().find(|o| o.key.id() == *signer) {
            return o.name.clone();
        }
        if r.authority.recovery.iter().any(|k| k.key.id() == *signer) {
            return "the words".into();
        }
    }
    "another key".into()
}

fn local_time(ms: u64) -> String {
    use chrono::TimeZone as _;
    i64::try_from(ms)
        .ok()
        .and_then(|ms| chrono::Local.timestamp_millis_opt(ms).single())
        .map_or_else(|| "?".into(), |t| t.format("%Y-%m-%d %H:%M").to_string())
}

/// After a loss or a theft: shows every change the members kept, newest
/// first, and asks for the last one the operator made themselves. Every
/// change after it is undone: the machines removed since come back and the
/// members added since are dropped. Enter picks the newest, which undoes
/// nothing, as after a loss. The words were typed once, before this. Asked
/// whenever none of --since, --restore or --drop is given.
fn undo_after_pick(
    input: &mut impl BufRead,
    g: &Gathered,
    me: &KeyId,
) -> anyhow::Result<(Vec<Member>, Vec<KeyId>)> {
    let history = g.history();
    let n = history.len();
    // Asked even when only the newest is known, so a script always answers
    // the same lines.
    eprintln!("What happened to this mesh, newest first:");
    for i in (0..n).rev() {
        let cur = &history[i].roster;
        let prev = i.checked_sub(1).map(|p| &history[p].roster);
        let what = match prev {
            None if cur.head.epoch == 0 && cur.head.number == 0 => "founded".to_owned(),
            None => "the oldest change kept".to_owned(),
            Some(p) => {
                let (members, other) = describe(p, cur);
                let all: Vec<String> = members.into_iter().chain(other).collect();
                if all.is_empty() {
                    "signed again, nothing listed changed".to_owned()
                } else {
                    all.join("; ")
                }
            }
        };
        eprintln!(
            "  {:>3}  {}  {:<12}  {what}",
            i + 1,
            local_time(cur.head.signed_at_ms),
            signed_by(prev, cur, &history[i].signer),
        );
    }
    let typed = prompt(
        input,
        &format!("Which is the last change you made yourself? [{n}: the newest, undo nothing] "),
    )?;
    let pick = match typed.trim() {
        "" => n,
        t => t
            .parse::<usize>()
            .ok()
            .filter(|p| (1..=n).contains(p))
            .ok_or_else(|| anyhow::anyhow!("Type a number from 1 to {n}. Nothing was signed"))?,
    };
    let last_good = history[pick - 1];
    let (restore, drop) = g.undo_after(last_good, me);
    if pick < n {
        let newest = &g.newest.roster.roster;
        eprintln!("Undoing every change after {pick}:");
        eprintln!(
            "  machines that come back: {}",
            list(restore.iter().map(|m| m.name.clone()))
        );
        eprintln!(
            "  members dropped, added since: {}",
            list(drop.iter().map(|k| name_of(newest, k)))
        );
        let (_, other) = describe(&last_good.roster, newest);
        if !other.is_empty() {
            eprintln!("  kept as they are now: {}", other.join("; "));
        }
    }
    show_claims(g, Some(last_good));
    Ok((restore, drop))
}

/// Shows what members say they refuse that no signed roster shown removes.
/// A member's answer is a claim: recovery never acts on it (review H3).
fn show_claims(g: &Gathered, since: Option<&koi_certmesh::chain::Verified>) {
    let claims = g.claims(since);
    if !claims.is_empty() {
        let newest = &g.newest.roster.roster;
        eprintln!(
            "Members say they refuse {}, but no signed roster shown removes them, so they are \
             not restored. Remove and admit them again if they should go or stay",
            list(claims.iter().map(|k| name_of(newest, k)))
        );
    }
}

/// The epoch start on the newest roster shown, carrying every removal a
/// roster shown made (review M2). Says which listed machines that removes
/// again: a roster removed them and none restored them since.
fn build(g: &Gathered, change: &Change) -> anyhow::Result<Roster> {
    let roster =
        recovery::build(&g.newest, &g.history(), change).map_err(|e| anyhow::anyhow!("{e}"))?;
    let again: Vec<String> = g
        .newest
        .roster
        .roster
        .members
        .iter()
        .filter(|m| roster.member(&m.key).is_none() && !change.drop.contains(&m.key))
        .map(|m| m.name.clone())
        .collect();
    if !again.is_empty() {
        eprintln!(
            "Removed by an earlier roster and listed again with no recovery since, so removed \
             again: {}. Restore one with koi certmesh recover --restore NAME.",
            again.join(", ")
        );
    }
    Ok(roster)
}

/// The next epoch's number: above any attempt recorded here.
fn number(prepared: &Value, g: &Gathered) -> u64 {
    let epoch = g.newest.starters.last().expect("genesis").roster.head.epoch + 1;
    let recorded = prepared["attempts"][doc::hex(&g.pin)]
        .as_array()
        .and_then(|a| Some((a.first()?.as_u64()?, a.get(1)?.as_u64()?)));
    recovery::next_number(epoch, recorded)
}

fn confirm(input: &mut impl BufRead, what: &str) -> anyhow::Result<()> {
    let yes = prompt(input, &format!("{what} Type yes: "))?;
    if yes.as_str() != "yes" {
        anyhow::bail!("Not confirmed. Nothing was signed");
    }
    Ok(())
}

/// Records the attempt, signs, gives the roster to the service when this
/// computer takes it, delivers it to every address, and reports.
#[allow(clippy::too_many_arguments)]
async fn sign_and_deliver(
    state: &Path,
    data_dir: &Path,
    g: &Gathered,
    roster: &Roster,
    signer: &aws_lc_rs::signature::PqdsaKeyPair,
    new_root: Option<&aws_lc_rs::signature::PqdsaKeyPair>,
    apply: Option<bool>,
    at: &[SocketAddr],
    after: &[Holder<'_>],
    web_authority_key: Option<&[u8]>,
) -> anyhow::Result<Value> {
    let (epoch, n) = (roster.head.epoch, roster.head.number);
    ask(
        state,
        json!({"op": "recover-attempt", "pin": doc::hex(&g.pin), "epoch": epoch, "number": n}),
    )
    .await?;
    let frame = recovery::sign(roster, signer, new_root).map_err(|e| anyhow::anyhow!("{e}"))?;
    let hash = doc::roster_hash(&roster.encode());
    let proof = recovery::proof_of(&g.pin, &g.newest, frame).map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut answer = json!({"signed": true, "pin": doc::hex(&g.pin), "epoch": epoch,
        "number": n, "roster": doc::hex(&hash)});
    if let Some(operator) = apply {
        let hints: Vec<String> = g.members.iter().map(|(_, a, _)| a.to_string()).collect();
        let applied = ask(
            state,
            json!({"op": "recover-apply", "pin": doc::hex(&g.pin),
                "proof": proof.iter().map(|f| STANDARD.encode(f)).collect::<Vec<_>>(),
                "hints": hints, "operator": operator,
                "web_authority_key": web_authority_key.map(|k| STANDARD.encode(k))}),
        )
        .await?;
        record_pin(data_dir, &g.pin, &applied)?;
        answer["here"] = applied;
    }
    let shown = Recoverer::new()?
        .ask_all(at, after, Some(&proof), LIMIT)
        .await;
    let mut report = recovery::delivered(&hash, &shown);
    // This computer, when it took the roster.
    let here = key_id(answer["here"]["machine"].as_str().unwrap_or("")).ok();
    if let (true, Some(me)) = (answer["here"]["applied"] == json!(true), here) {
        if !report.iter().any(|d| d.member == me) {
            report.push(recovery::Delivered {
                member: me,
                at: SocketAddr::from(([127, 0, 0, 1], 0)),
                holds: true,
                refuses: Vec::new(),
            });
        }
    }
    // A removed machine can still answer that it holds the new roster; only
    // the members it lists are counted.
    let holding: Vec<String> = report
        .iter()
        .filter(|d| d.holds && roster.members.iter().any(|m| m.key == d.member))
        .map(|d| name_of(roster, &d.member))
        .collect();
    let refusing: Vec<Value> = report
        .iter()
        .filter(|d| !d.refuses.is_empty())
        .map(|d| {
            json!({"member": name_of(roster, &d.member),
                "refuses": d.refuses.iter().map(|k| name_of(roster, k)).collect::<Vec<_>>()})
        })
        .collect();
    let missing: Vec<String> = recovery::not_holding(roster, &report)
        .iter()
        .map(|k| name_of(roster, k))
        .collect();
    let mut summary = format!(
        "{} of {} listed members hold the new roster.",
        holding.len(),
        roster.members.len()
    );
    if !refusing.is_empty() {
        summary.push_str(
            " Some still refuse a machine this roster lists, because they saw it removed: run \
             recover again with --restore for each one to list it again.",
        );
    }
    answer["delivery"] = json!({"summary": summary, "holding": holding,
        "refusing": refusing, "not_holding": missing});
    Ok(answer)
}

pub async fn run(
    command: &CertmeshSubcommand,
    state: &Path,
    data_dir: &Path,
    input: &mut impl BufRead,
) -> anyhow::Result<Value> {
    match command {
        CertmeshSubcommand::Recover(CertmeshRecoverArgs {
            name,
            since,
            restore,
            drop,
            keep_operators,
            at,
            standby: with_standby,
        }) => {
            let prepared = ask(
                state,
                json!({"op": "recover-prepare", "operator": true, "web_gather": !*keep_operators}),
            )
            .await?;
            let at = addresses(&prepared, at)?;
            let machine = key_id(prepared["machine"].as_str().unwrap_or(""))?;
            let operator_key =
                PublicKey::from_slice(&unhex(prepared["operator_key"].as_str().unwrap_or(""))?)?;
            let (key, pin, secret) = if *with_standby {
                let pin = key_id(prepared["pin"].as_str().ok_or_else(|| {
                    anyhow::anyhow!("This machine holds no mesh, so no standby key")
                })?)?;
                let held = ask(state, json!({"op": "standby-key"})).await?;
                let sealed: standby::Sealed = serde_json::from_value(held["standby"].clone())?;
                let pass = prompt_secret(input, "Standby passphrase: ")?;
                (
                    standby::open(&pass, &sealed).map_err(|e| anyhow::anyhow!("{e}"))?,
                    Some(pin),
                    None,
                )
            } else {
                let secret = read_words(input, "Recovery words")?;
                (secret.recovery_key()?, None, Some(secret))
            };
            let holders = [Holder { key: &key, pin }];
            let g = find(input, &holders, pin, &at).await?;
            if *with_standby
                && g.newest.starters.last().expect("genesis").epoch_by
                    != koi_certmesh::document::RecoveryRole::Recovery
            {
                anyhow::bail!(
                    "The standby started the newest epoch, so it cannot start the next one. \
                     Recover with the words. Nothing was signed"
                );
            }
            let newest = &g.newest.roster.roster;
            let (restoring, dropping) = if since.is_none() && restore.is_empty() && drop.is_empty()
            {
                undo_after_pick(input, &g, &machine)?
            } else {
                let since_roster = match since {
                    Some(date) => {
                        let at_ms = since_ms(date)?;
                        let kept = g.as_of(at_ms).ok_or_else(|| {
                            anyhow::anyhow!("No member keeps a roster from {date} or before")
                        })?;
                        let said = changes(&kept.roster, newest);
                        eprintln!("Since {date}:");
                        if said.is_empty() {
                            eprintln!("  nothing changed");
                        }
                        for line in said {
                            eprintln!("  {line}");
                        }
                        Some(kept)
                    }
                    None => None,
                };
                let restorable = g.restorable(since_roster);
                let mut restoring = Vec::new();
                for want in restore {
                    let m = restorable.iter().find(|m| &m.name == want).ok_or_else(|| {
                        anyhow::anyhow!(
                        "{want} was not shown removed, so it is not restored. Nothing was signed"
                    )
                    })?;
                    restoring.push(m.clone());
                }
                let offered: Vec<&str> = restorable
                    .iter()
                    .filter(|m| !restore.contains(&m.name))
                    .map(|m| m.name.as_str())
                    .collect();
                if !offered.is_empty() {
                    eprintln!(
                        "Shown removed, and not restored: {}. Restore one with --restore NAME.",
                        offered.join(", ")
                    );
                }
                show_claims(&g, since_roster);
                let mut dropping = Vec::new();
                for d in drop {
                    let m = newest
                        .members
                        .iter()
                        .find(|m| &m.name == d)
                        .ok_or_else(|| anyhow::anyhow!("No member is named {d}"))?;
                    dropping.push(m.key);
                }
                (restoring, dropping)
            };
            let here = name
                .clone()
                .or_else(|| prepared["name"].as_str().map(str::to_owned))
                .unwrap_or_else(founding::default_name);
            let mut operators = if *keep_operators {
                newest.authority.operators.clone()
            } else {
                Vec::new()
            };
            operators.retain(|o| o.name != here);
            operators.push(OperatorKey {
                key: operator_key,
                name: here.clone(),
            });
            let add = (prepared["member"] != json!(true)).then(|| Member {
                key: machine,
                name: here.clone(),
                duties: Duties(0),
                evidence: Evidence::Recovery,
                role: Role::Member,
                web: None,
                renewal: None,
                guest: None,
            });
            // The web branch, from the key the words derive. Retired
            // operator computers each held the web authority's working
            // copy, so retiring them replaces the web root (L2).
            let replace_web = !*keep_operators;
            let web = match (&secret, newest.authority.web.is_some()) {
                (Some(secret), true) => {
                    let mut web_keys = gathered(&prepared, "web_keys")?;
                    if let Some(hex) = prepared["web_key"].as_str() {
                        let point: koi_certmesh::web::Point = unhex(hex)?
                            .try_into()
                            .map_err(|_| anyhow::anyhow!("bad web_key"))?;
                        web_keys.insert(machine, point);
                    }
                    let (suffix_key, replace) =
                        koi_certmesh::web::words_web(newest, secret, replace_web)
                            .map_err(|e| anyhow::anyhow!("{e}"))?;
                    Some(recovery::WebChange {
                        suffix_key,
                        replace,
                        web_keys,
                        renewal_keys: gathered(&prepared, "renewal_keys")?,
                    })
                }
                _ => None,
            };
            std::mem::drop(secret);
            let change = Change {
                drop: dropping,
                restore: restoring,
                operators: Some(operators),
                recovery: None,
                add,
                number: number(&prepared, &g),
                now_ms: now_ms(),
                web,
            };
            let roster = build(&g, &change)?;
            eprintln!(
                "Epoch {} starts with {} members listed; restored: {}; dropped: {}; operator \
                 computers: {}.",
                roster.head.epoch,
                roster.members.len(),
                list(change.restore.iter().map(|m| m.name.clone())),
                list(change.drop.iter().map(|k| name_of(newest, k))),
                list(roster.authority.operators.iter().map(|o| o.name.clone())),
            );
            let web_key = change.web.as_ref().map(|w| w.suffix_key.clone());
            if newest.authority.web.is_some() {
                eprintln!(
                    "{}",
                    match &change.web {
                        Some(w) if w.replace => {
                            "The web root is replaced: members install the new one by \
                             themselves, and a device without Koi needs it by hand."
                        }
                        Some(_) => {
                            "The web root stays. Each restored machine makes a new web key, \
                             which a keeper signs, or the next approval when no keeper renews."
                        }
                        None => {
                            "The web branch is unchanged: a standby key derives no web \
                             authority. Run replace-web-root with the words when you have them."
                        }
                    }
                );
            }
            confirm(input, "Sign this roster with the words?")?;
            sign_and_deliver(
                state,
                data_dir,
                &g,
                &roster,
                &key,
                None,
                Some(true),
                &at,
                &holders,
                web_key.as_deref().map(Vec::as_slice),
            )
            .await
        }
        CertmeshSubcommand::ReplaceWords { mesh, at } => {
            let prepared = ask(state, json!({"op": "recover-prepare", "web_gather": true})).await?;
            let at = addresses(&prepared, at)?;
            let old = read_words(input, "The recovery words now")?.recovery_key()?;
            let holders = [Holder {
                key: &old,
                pin: None,
            }];
            let g = find(input, &holders, None, &at).await?;
            let new = Secret::generate()?;
            let new_key = new.recovery_key()?;
            {
                let words = new.words();
                let list: Vec<&str> = words.split(' ').collect();
                let sheet = Zeroizing::new(founding::sheet(mesh, &g.pin, &words));
                let mut out = io::stdout().lock();
                out.write_all(sheet.as_bytes())?;
                out.flush()?;
                for position in founding::sample(founding::TYPE_BACK, list.len())? {
                    let typed = prompt(input, &format!("Type word {}: ", position + 1))?;
                    if typed.as_str() != list[position] {
                        anyhow::bail!(
                            "That word does not match the new sheet. Nothing was signed; the old \
                             words still hold"
                        );
                    }
                }
            }
            let mut keys = vec![RecoveryKey {
                role: RecoveryRole::Recovery,
                key: new.recovery_public()?,
            }];
            keys.extend(
                g.newest
                    .roster
                    .roster
                    .authority
                    .recovery
                    .iter()
                    .filter(|k| k.role == RecoveryRole::Standby)
                    .cloned(),
            );
            // The old words derive the web authority's key too, so it goes
            // with them: the web root moves to the new words.
            let web = if g.newest.roster.roster.authority.web.is_some() {
                Some(recovery::WebChange {
                    suffix_key: koi_certmesh::web::words_web(&g.newest.roster.roster, &new, true)
                        .map_err(|e| anyhow::anyhow!("{e}"))?
                        .0,
                    replace: true,
                    web_keys: gathered(&prepared, "web_keys")?,
                    renewal_keys: gathered(&prepared, "renewal_keys")?,
                })
            } else {
                None
            };
            let change = Change {
                recovery: Some(keys),
                number: number(&prepared, &g),
                now_ms: now_ms(),
                web,
                ..Change::default()
            };
            let roster = build(&g, &change)?;
            let web_key = change.web.as_ref().map(|w| w.suffix_key.clone());
            let member = prepared["member"] == json!(true);
            let after = [
                Holder {
                    key: &new_key,
                    pin: None,
                },
                Holder {
                    key: &old,
                    pin: None,
                },
            ];
            let mut answer = sign_and_deliver(
                state,
                data_dir,
                &g,
                &roster,
                &old,
                Some(&new_key),
                member.then_some(false),
                &at,
                &after,
                web_key.as_deref().map(Vec::as_slice),
            )
            .await?;
            answer["delivery"]["lacking_checkpoint"] = answer["delivery"]["not_holding"].clone();
            answer["replaced"] = json!(true);
            Ok(answer)
        }
        CertmeshSubcommand::ReplaceWebRoot { at } => {
            // Review M3: like every epoch start the words sign, it is built
            // on the newest roster recovery gathers, and the attempt is
            // recorded before it is signed. Only an operator computer keeps
            // the new web authority's key, which approvals sign with.
            let prepared = ask(state, json!({"op": "recover-prepare", "web_gather": true})).await?;
            if prepared["operator"] != json!(true) {
                anyhow::bail!(
                    "Run replace-web-root on an operator computer: it keeps the new web \
                     authority's key, which approvals sign with. Nothing was signed"
                );
            }
            let at = addresses(&prepared, at)?;
            let secret = read_words(input, "Recovery words")?;
            let key = secret.recovery_key()?;
            let holders = [Holder {
                key: &key,
                pin: None,
            }];
            let g = find(input, &holders, None, &at).await?;
            let newest = &g.newest.roster.roster;
            if newest.authority.web.is_none() {
                anyhow::bail!("This mesh has no web branch. Nothing was signed");
            }
            let suffix_key = koi_certmesh::web::words_web(newest, &secret, true)
                .map_err(|e| anyhow::anyhow!("{e}"))?
                .0;
            drop(secret);
            let change = Change {
                number: number(&prepared, &g),
                now_ms: now_ms(),
                web: Some(recovery::WebChange {
                    suffix_key,
                    replace: true,
                    web_keys: gathered(&prepared, "web_keys")?,
                    renewal_keys: gathered(&prepared, "renewal_keys")?,
                }),
                ..Change::default()
            };
            let roster = build(&g, &change)?;
            let web_key = change.web.as_ref().map(|w| w.suffix_key.clone());
            confirm(
                input,
                "The web root is replaced: every member's web authority is signed again under a \
                 new root, members install it by themselves, and a device without Koi needs it \
                 by hand.",
            )?;
            sign_and_deliver(
                state,
                data_dir,
                &g,
                &roster,
                &key,
                None,
                Some(false),
                &at,
                &holders,
                web_key.as_deref().map(Vec::as_slice),
            )
            .await
        }
        CertmeshSubcommand::Operator { command } => {
            let (adding, at) = match command {
                CertmeshOperatorCommand::Add { name, at } => (Some(name.clone()), at),
                CertmeshOperatorCommand::Retire { at, .. } => (None, at),
            };
            let prepared = ask(
                state,
                json!({"op": "recover-prepare", "operator": adding.is_some()}),
            )
            .await?;
            let at = addresses(&prepared, at)?;
            let secret = read_words(input, "Recovery words")?;
            let key = secret.recovery_key()?;
            let holders = [Holder {
                key: &key,
                pin: None,
            }];
            let g = find(input, &holders, None, &at).await?;
            let mut operators = g
                .newest
                .starters
                .last()
                .expect("genesis")
                .roster
                .authority
                .operators
                .clone();
            match command {
                CertmeshOperatorCommand::Add { name, .. } => {
                    let name = name.clone().unwrap_or_else(founding::default_name);
                    if operators.iter().any(|o| o.name == name) {
                        anyhow::bail!("An operator computer is already named {name}");
                    }
                    operators.push(OperatorKey {
                        key: PublicKey::from_slice(&unhex(
                            prepared["operator_key"].as_str().unwrap_or(""),
                        )?)?,
                        name,
                    });
                }
                CertmeshOperatorCommand::Retire { name, .. } => {
                    let before = operators.len();
                    operators.retain(|o| &o.name != name);
                    if operators.len() == before {
                        anyhow::bail!("No operator computer is named {name}");
                    }
                }
            }
            let change = Change {
                operators: Some(operators),
                number: number(&prepared, &g),
                now_ms: now_ms(),
                ..Change::default()
            };
            let roster = build(&g, &change)?;
            // A computer added gets the web authority's working copy, so
            // its approvals sign web authorities.
            let web_key = match (&adding, roster.authority.web.is_some()) {
                (Some(_), true) => koi_certmesh::web::suffix_key(&roster, &secret, false).ok(),
                _ => None,
            };
            drop(secret);
            confirm(
                input,
                &format!(
                    "The operator computers become: {}.",
                    list(roster.authority.operators.iter().map(|o| o.name.clone()))
                ),
            )?;
            let member = prepared["member"] == json!(true);
            let apply = if adding.is_some() {
                Some(true)
            } else {
                member.then_some(false)
            };
            sign_and_deliver(
                state,
                data_dir,
                &g,
                &roster,
                &key,
                None,
                apply,
                &at,
                &holders,
                web_key.as_deref().map(Vec::as_slice),
            )
            .await
        }
        CertmeshSubcommand::Standby { command } => {
            let at = match command {
                CertmeshStandbyCommand::Enable { at } | CertmeshStandbyCommand::Retire { at } => at,
            };
            let prepared = ask(state, json!({"op": "recover-prepare"})).await?;
            if prepared["member"] != json!(true) {
                anyhow::bail!("The standby holder must be a member of the mesh");
            }
            let at = addresses(&prepared, at)?;
            let key = read_words(input, "Recovery words")?.recovery_key()?;
            let holders = [Holder {
                key: &key,
                pin: None,
            }];
            let g = find(input, &holders, None, &at).await?;
            let newest = &g.newest.roster.roster;
            let mut keys: Vec<RecoveryKey> = newest
                .authority
                .recovery
                .iter()
                .filter(|k| k.role == RecoveryRole::Recovery)
                .cloned()
                .collect();
            let sealed = match command {
                CertmeshStandbyCommand::Enable { .. } => {
                    if newest.mode == Mode::Manual {
                        anyhow::bail!("A mesh in manual mode offers no standby holder");
                    }
                    let pass = prompt_secret(input, "A passphrase for the standby key: ")?;
                    let again = prompt_secret(input, "The passphrase again: ")?;
                    if pass != again {
                        anyhow::bail!("The passphrases differ. Nothing was signed");
                    }
                    let (public, sealed) =
                        standby::make(&pass).map_err(|e| anyhow::anyhow!("{e}"))?;
                    keys.push(RecoveryKey {
                        role: RecoveryRole::Standby,
                        key: public,
                    });
                    Some(sealed)
                }
                CertmeshStandbyCommand::Retire { .. } => None,
            };
            let change = Change {
                recovery: Some(keys),
                number: number(&prepared, &g),
                now_ms: now_ms(),
                ..Change::default()
            };
            let roster = build(&g, &change)?;
            confirm(
                input,
                if sealed.is_some() {
                    "This machine becomes the standby holder: a second place the mesh can be \
                     taken from."
                } else {
                    "The standby holder is retired, and members refuse it from then on."
                },
            )?;
            let mut answer = sign_and_deliver(
                state,
                data_dir,
                &g,
                &roster,
                &key,
                None,
                Some(false),
                &at,
                &holders,
                None,
            )
            .await?;
            answer["standby"] = match sealed {
                Some(sealed) => ask(state, json!({"op": "standby-keep", "standby": sealed}))
                    .await?["standby"]
                    .clone(),
                None => {
                    ask(state, json!({"op": "standby-forget"})).await?;
                    json!("retired")
                }
            };
            Ok(answer)
        }
        CertmeshSubcommand::Leave { .. } => {
            // Confirmed by `certmesh::run` before it takes standard input.
            let mut left = ask(state, json!({"op": "leave"})).await?;
            left["here"] = leave_as_root(data_dir)?;
            Ok(left)
        }
        _ => unreachable!("routed by certmesh::run"),
    }
}

fn list(names: impl Iterator<Item = String>) -> String {
    let all: Vec<String> = names.collect();
    if all.is_empty() {
        "none".into()
    } else {
        all.join(", ")
    }
}

/// A passphrase, typed; kept as typed (not lowercased).
fn prompt_secret(input: &mut impl BufRead, text: &str) -> anyhow::Result<Zeroizing<String>> {
    eprint!("{text}");
    io::stderr().flush()?;
    let mut line = Zeroizing::new(String::new());
    if input.read_line(&mut line)? == 0 {
        anyhow::bail!("Input ended");
    }
    Ok(Zeroizing::new(
        line.trim_end_matches(['\r', '\n']).to_owned(),
    ))
}

/// On Linux, as root, for the machine service: removes the pin root
/// recorded, the web root installed at join with the browsers' policies and
/// the name rule, and the staged proof.
fn leave_as_root(data_dir: &Path) -> anyhow::Result<Value> {
    // Windows (row 0.10, option B): an administrator removes the pin and
    // the stage, and the system step removes what it installed.
    #[cfg(windows)]
    if data_dir == crate::platform::windows::service_data_dir()
        && crate::platform::elevate::is_elevated()
    {
        return Ok(crate::platform::windows_system::leave());
    }
    if !cfg!(target_os = "linux")
        || data_dir != Path::new(super::certmesh::MACHINE_DATA_DIR)
        || koi_crypto::private::process_account().id != "0"
    {
        return Ok(json!({"pin_record": "not here"}));
    }
    let mut done = json!({});
    done["pin_record"] = json!(remove(Path::new(super::certmesh::PIN_FILE)));
    done["web_root"] = super::certmesh::remove_web_root()?;
    done["staged"] = json!(remove(
        &Path::new(super::certmesh::MACHINE_DATA_DIR).join("web-root.proof")
    ));
    Ok(done)
}

fn remove(path: &Path) -> &'static str {
    match std::fs::remove_file(path) {
        Ok(()) => "removed",
        Err(e) if e.kind() == io::ErrorKind::NotFound => "none",
        Err(_) => "could not be removed",
    }
}

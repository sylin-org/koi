//! The service's part of loss and recovery (plan Phase 6). The words never
//! reach it: the command line types them, finds the mesh, builds and signs
//! the roster that starts the next epoch, and delivers it (`crate::recovery`).
//! The service makes the operator key a recovering computer will hold, says
//! where members may answer, records each attempt before it is signed, takes
//! the signed roster, keeps the standby's encrypted key, and leaves.

use std::{collections::BTreeSet, fs};

use aws_lc_rs::signature::{KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::*;
use crate::{chain::Proof, document::Mode, standby};

/// Each mesh's last recovery attempt here, by pin: written before the
/// command line signs, so a second attempt always goes higher.
pub const ATTEMPTS_FILE: &str = "roster-recovery-attempts.json";

/// What recovery would rest on here, read-only. Provisional.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct RecoveryStatus {
    /// The held checkpoint (hex): the pin until a recovery-level key is
    /// replaced or retired.
    pub checkpoint: Option<String>,
    /// Whether the checkpoint is a roster after the first.
    pub checkpoint_set: bool,
    /// Joined members that last said they hold a roster without it.
    pub lacking_checkpoint: Vec<String>,
    /// The recovery-level keys the held roster names: `recovery` or
    /// `standby`, each with its key id.
    pub recovery_keys: Vec<RecoveryKeyStatus>,
    /// How many rosters this machine keeps, and the oldest and newest
    /// adoption times among them (ms since 1970).
    pub kept: usize,
    pub kept_oldest_ms: Option<u64>,
    pub kept_newest_ms: Option<u64>,
    /// Whether this machine keeps a standby holder's encrypted key.
    pub standby_held: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct RecoveryKeyStatus {
    pub role: String,
    pub key: String,
}

impl CertmeshRuntime {
    /// What recovery would rest on here.
    pub fn recovery_status(&self) -> RecoveryStatus {
        let mut out = RecoveryStatus {
            standby_held: self.dir.join(standby::FILE).exists(),
            ..RecoveryStatus::default()
        };
        let Some(node) = self.current() else {
            return out;
        };
        let (kept, oldest, newest) = node.kept_summary();
        out.kept = kept;
        out.kept_oldest_ms = oldest;
        out.kept_newest_ms = newest;
        let Some(links) = node.links() else {
            return out;
        };
        let held = links.trust.held();
        let roster = &held.current().roster;
        out.checkpoint = Some(doc::hex(&held.checkpoint));
        out.checkpoint_set = held.checkpoint != held.pin;
        out.lacking_checkpoint = crate::attention::lacks_checkpoint(&held, &links.links())
            .iter()
            .map(|k| {
                roster
                    .member(k)
                    .map_or_else(|| doc::hex(k), |m| m.name.clone())
            })
            .collect();
        out.recovery_keys = roster
            .authority
            .recovery
            .iter()
            .map(|k| RecoveryKeyStatus {
                role: match k.role {
                    doc::RecoveryRole::Recovery => "recovery",
                    doc::RecoveryRole::Standby => "standby",
                }
                .into(),
                key: doc::hex(&k.key.id()),
            })
            .collect();
        out
    }

    /// Makes the operator key a recovering computer will hold when asked,
    /// and says what the command line needs: this machine's key id, whether
    /// it is a member and whether an operator computer, the addresses
    /// members may answer at, and the attempts recorded here.
    pub(super) fn recover_prepare(&self, request: &Value) -> Result<Value> {
        let me = node::machine_id(&self.dir)?;
        let mut answer = json!({"machine": doc::hex(&me),
            "operator": self.has_secret(operator::OPERATOR_KEY)});
        if request.get("operator").and_then(Value::as_bool) == Some(true) {
            let pair = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING)
                .map_err(|_| "Could not make an operator key")?;
            let pkcs8 = Zeroizing::new(
                pair.to_pkcs8v1()
                    .map_err(|_| "Could not encode the operator key")?
                    .as_ref()
                    .to_vec(),
            );
            answer["operator_key"] = json!(doc::hex(pair.public_key().as_ref()));
            self.approvals.lock().expect("approvals").pending_recovery = Some(pkcs8);
            // The web key this machine's branch serves under, for its
            // machine web authority in the recovery roster.
            if let Some(web) = &self.web {
                answer["web_key"] = json!(doc::hex(&web.point()));
            }
        }
        let mut at: BTreeSet<SocketAddr> = BTreeSet::new();
        if let Some(node) = self.current() {
            let held = node.links().map(|l| l.trust.held());
            answer["member"] = json!(held.as_ref().is_some_and(|h| h.lists(&me)));
            if let Some(name) = held
                .as_ref()
                .and_then(|h| h.current().roster.member(&me).map(|m| m.name.clone()))
            {
                answer["name"] = json!(name);
            }
            answer["pin"] = json!(node.status().pin.map(|p| doc::hex(&p)));
            let own = node.address();
            at.insert(if own.ip().is_unspecified() {
                SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), own.port())
            } else {
                own
            });
            if let Some(links) = node.links() {
                at.extend(links.addresses().borrow().values().copied());
            }
        }
        if let Some(mdns) = &self.mdns {
            for r in &mdns.snapshot().records {
                let ours = r
                    .service_type
                    .trim_end_matches('.')
                    .trim_end_matches(".local")
                    == mdns_tag::SERVICE_TYPE;
                if let (true, Some(ip), Some(port)) = (ours, r.ip.as_deref(), r.port)
                    && let Ok(ip) = ip.parse()
                {
                    at.insert(SocketAddr::new(ip, port));
                }
            }
        }
        answer["addresses"] = json!(at.iter().map(ToString::to_string).collect::<Vec<_>>());
        answer["attempts"] = self.attempts()?;
        Ok(answer)
    }

    fn attempts(&self) -> Result<Value> {
        match fs::read(self.dir.join(ATTEMPTS_FILE)) {
            Ok(bytes) if bytes.len() <= 64 * 1024 => Ok(serde_json::from_slice(&bytes)?),
            Ok(_) => Err("The recovery record is larger than its limit".into()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(json!({})),
            Err(e) => Err(e.into()),
        }
    }

    /// Records an attempt at `epoch` and `number` for the mesh `pin` before
    /// it is signed. An attempt not above the one recorded is refused.
    pub(super) fn recover_attempt(&self, request: &Value) -> Result<Value> {
        let pin = parse_pin(request.get("pin").and_then(Value::as_str).unwrap_or(""))?;
        let epoch = request
            .get("epoch")
            .and_then(Value::as_u64)
            .ok_or("No epoch")?;
        let number = request
            .get("number")
            .and_then(Value::as_u64)
            .ok_or("No number")?;
        let mut all = self.attempts()?;
        let key = doc::hex(&pin);
        if let Some([e, n]) = all.get(&key).and_then(|v| {
            let a = v.as_array()?;
            Some([a.first()?.as_u64()?, a.get(1)?.as_u64()?])
        }) && (epoch, number) <= (e, n)
        {
            return Err("An attempt at this epoch and number was recorded already: \
                        recover again for a higher one"
                .into());
        }
        all[key] = json!([epoch, number]);
        koi_crypto::private::write_private(
            &self.dir.join(ATTEMPTS_FILE),
            &serde_json::to_vec(&all)?,
        )?;
        Ok(json!({"recorded": [epoch, number]}))
    }

    /// Takes a roster the words signed. When this computer is to hold the
    /// operator key `recover-prepare` made, the roster must name it; the key
    /// is kept and any operator key held before is forgotten. A computer
    /// with no mesh is given the pin first and calls `hints`.
    pub(super) async fn recover_apply(&self, request: &Value) -> Result<Value> {
        let pin = parse_pin(request.get("pin").and_then(Value::as_str).unwrap_or(""))?;
        let frames: Vec<Vec<u8>> = request
            .get("proof")
            .and_then(Value::as_array)
            .ok_or("No proof")?
            .iter()
            .map(|f| STANDARD.decode(f.as_str().unwrap_or("")))
            .collect::<std::result::Result<_, _>>()?;
        let hints: Vec<SocketAddr> = request
            .get("hints")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|h| h.as_str()?.parse().ok())
            .collect();
        let refs: Vec<&[u8]> = frames.iter().map(Vec::as_slice).collect();
        let proof = Proof::verify(&pin, &refs)?;
        let operator = request.get("operator").and_then(Value::as_bool) == Some(true);
        let _turn = self.opening.lock().await;
        let mut seal = None;
        if operator {
            let pending = self
                .approvals
                .lock()
                .expect("approvals")
                .pending_recovery
                .take()
                .ok_or("No recovery is in progress on this computer")?;
            let pair = PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, &pending)
                .map_err(|_| "Invalid operator key")?;
            let named = proof
                .starters
                .last()
                .expect("genesis")
                .roster
                .authority
                .operators
                .iter()
                .any(|o| &o.key.0[..] == pair.public_key().as_ref());
            if !named {
                return Err("The roster does not name this computer's new operator key".into());
            }
            self.forget_secret(operator::OPERATOR_KEY);
            seal = self.keep_secret(operator::OPERATOR_KEY, pending)?;
        }
        // The web authority's working copy the words derived: kept by an
        // operator computer only when it is the key of the authority the
        // signed roster carries.
        let operator_here = operator || self.has_secret(operator::OPERATOR_KEY);
        let web_key = match request.get("web_authority_key").and_then(Value::as_str) {
            Some(b64) if operator_here => {
                let key = Zeroizing::new(STANDARD.decode(b64)?);
                let carried = proof
                    .roster
                    .roster
                    .authority
                    .web
                    .as_ref()
                    .and_then(|w| crate::web::pki::Info::read(&w.authority).ok()?.point);
                if carried.is_none() || carried != crate::web::pki::point_of(&key).ok() {
                    return Err("The web authority key is not the one the roster carries".into());
                }
                Some(key)
            }
            _ => None,
        };
        let node = match self.current() {
            Some(node) => {
                if node.status().pin != Some(pin) {
                    return Err("This computer belongs to another mesh: leave it first".into());
                }
                for h in &hints {
                    node.hint(*h);
                }
                node
            }
            None => self.start(Some(pin), hints).await?,
        };
        let outcome = node.offer(&frames, &[]).await?;
        let mut web_kept = false;
        let web_seal = match web_key {
            Some(key) if matches!(outcome, Outcome::Adopted { .. }) => {
                self.forget_secret(operator::WEB_AUTHORITY_KEY);
                web_kept = true;
                self.keep_secret(operator::WEB_AUTHORITY_KEY, key)?
            }
            _ => None,
        };
        let s = node.status();
        let mut answer = json!({
            "applied": matches!(outcome, Outcome::Adopted { .. }),
            "machine": doc::hex(&node::machine_id(&self.dir)?),
            "pin": doc::hex(&pin),
            "epoch": s.epoch,
            "number": s.number,
        });
        if web_kept {
            answer["web_authority_key"] = json!("kept");
        }
        let seals: Vec<Value> = seal.into_iter().chain(web_seal).collect();
        if !seals.is_empty() {
            answer["seal"] = json!(seals);
        }
        Ok(answer)
    }

    /// Keeps the standby's encrypted key, for a member whose roster is in
    /// automatic mode. The passphrase and the key never come here.
    pub(super) fn standby_keep(&self, request: &Value) -> Result<Value> {
        let node = self.current().ok_or("This computer holds no roster")?;
        let held = node
            .links()
            .ok_or("This computer holds no roster")?
            .trust
            .held();
        if held.current().roster.mode == Mode::Manual {
            return Err("A mesh in manual mode offers no standby holder".into());
        }
        let sealed: standby::Sealed =
            serde_json::from_value(request.get("standby").cloned().ok_or("No standby key")?)?;
        koi_crypto::private::write_private(
            &self.dir.join(standby::FILE),
            &serde_json::to_vec(&sealed)?,
        )?;
        Ok(json!({"standby": "kept"}))
    }

    /// The standby's encrypted key, for the command line to open.
    pub(super) fn standby_key(&self) -> Result<Value> {
        let bytes = fs::read(self.dir.join(standby::FILE))
            .map_err(|_| "This computer holds no standby key")?;
        let sealed: standby::Sealed = serde_json::from_slice(&bytes)?;
        Ok(json!({"standby": sealed}))
    }

    pub(super) fn standby_forget(&self) -> Result<Value> {
        let _ = fs::remove_file(self.dir.join(standby::FILE));
        Ok(json!({"standby": "forgotten"}))
    }

    /// Leaves the mesh with nothing but local administration (ADR-048
    /// section 8): the machine stops, and its machine key, pin, checkpoint,
    /// roster, kept rosters, remembered removals, invites, code state,
    /// recovery record, standby key and sealed secrets are deleted. The
    /// command line, as root, removes the pin record and the web root.
    pub(super) async fn leave(&self) -> Result<Value> {
        let _turn = self.opening.lock().await;
        let running = self.running.lock().expect("running").take();
        let was = running.is_some();
        if let Some(Running { node, task }) = running {
            node.stop();
            let _ = task.await;
        }
        self.node.send_replace(None);
        self.advert.send_replace(None);
        let mut removed = node::forget(&self.dir);
        for f in [
            operator::INVITES_FILE,
            operator::CODE_STATE_FILE,
            ATTEMPTS_FILE,
            standby::FILE,
        ] {
            if fs::remove_file(self.dir.join(f)).is_ok() {
                removed.push(f.to_owned());
            }
        }
        for label in operator::SEALED_LABELS {
            if self.has_secret(label) {
                removed.push(label.to_owned());
            }
            self.forget_secret(label);
        }
        *self.approvals.lock().expect("approvals") = operator::Approvals::default();
        // The web branch stops serving and answering and removes its staged
        // proof, so the root step removes the web root, the browsers'
        // policies and the name rule (Gate 6 line 9).
        if let Some(web) = &self.web {
            match web.leave() {
                Ok(()) => removed.push("web".to_owned()),
                Err(error) => tracing::warn!(%error, "Certmesh web branch could not leave"),
            }
        }
        tracing::info!(was_member = was, "Certmesh left its mesh");
        Ok(json!({"left": true, "removed": removed}))
    }
}

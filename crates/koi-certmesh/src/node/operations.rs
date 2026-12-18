//! What a member may ask this machine to do over its Joined link, and what
//! this machine asks of others (plan Phase 5): grants, the operations they
//! allow, and the attention list an operation shows.

use serde_json::{Value, json};

use super::*;
use crate::{
    attention::{self, AttentionItem},
    grants::{self, Grant},
};

impl Node {
    /// The attention list, computed now from what this machine holds and
    /// its links. Empty before a roster is held.
    pub fn attention(&self) -> Vec<AttentionItem> {
        let Some(links) = self.links() else {
            return Vec::new();
        };
        let failed = self.save_failed.lock().expect("save").clone();
        attention::of(self.me, &links, failed.as_deref(), self.now())
    }

    /// The handler the links answer members' calls with.
    pub(super) fn operations(&self) -> CallHandler {
        let node = self.me_weak.clone();
        Arc::new(move |caller, body| {
            let node = node.clone();
            Box::pin(async move {
                let answer = match node.upgrade() {
                    Some(n) => n.answer(caller, &body),
                    None => Err("This machine is stopping".into()),
                };
                let value = match answer {
                    Ok(v) => json!({ "answer": v }),
                    Err(e) => json!({ "error": e }),
                };
                serde_json::to_vec(&value).unwrap_or_default()
            })
        })
    }

    /// One member's call, checked when it arrives: the operation is one a
    /// machine grants, the caller's key is accepted here now, and this
    /// machine's own record grants it that operation.
    fn answer(&self, caller: KeyId, body: &[u8]) -> std::result::Result<Value, String> {
        // The web branch's calls (Phase 7) are duties a keeper serves and a
        // member's chain, answered to any member this machine accepts now;
        // they grant nothing on this machine.
        if let Ok(call) = serde_json::from_slice::<Value>(body)
            && call
                .get("op")
                .and_then(Value::as_str)
                .is_some_and(|o| o.starts_with("web-"))
        {
            let links = self.links().ok_or("This machine holds no roster")?;
            if !links.trust.view().accepts(&caller) {
                return Err("This machine does not accept that key".into());
            }
            let web = self.web.get().ok_or("This machine has no web branch")?;
            let held = links.trust.held();
            return web.answer(&held.current().roster, &self.me, &caller, &call);
        }
        let op = grants::parse_call(body)?;
        let links = self.links().ok_or("This machine holds no roster")?;
        if !links.trust.view().accepts(&caller) {
            return Err("This machine does not accept that key".into());
        }
        let saved = self.saved.lock().expect("saved").grants.clone();
        if !grants::allows(&saved, &self.me, &caller, op) {
            return Err(format!("This machine grants that key no {op}"));
        }
        match op {
            "status" => {
                let s = self.status();
                let name = links
                    .trust
                    .held()
                    .current()
                    .roster
                    .member(&self.me)
                    .map(|m| m.name.clone());
                Ok(json!({
                    "name": name,
                    "state": s.state.word(),
                    "state_reason": s.state_reason,
                    "number": s.number,
                    "freshness": s.reason,
                    "attention": self.attention(),
                }))
            }
            _ => Err("This machine grants no such operation".into()),
        }
    }

    /// A listed member's key by its roster name.
    fn member_key(&self, name: &str) -> Result<KeyId> {
        let links = self.links().ok_or("This machine holds no roster")?;
        let held = links.trust.held();
        held.current()
            .roster
            .members
            .iter()
            .find(|m| m.name == name)
            .map(|m| m.key)
            .ok_or_else(|| format!("No member is named {name}").into())
    }

    /// The grants this machine made. A record that names another machine
    /// grants nothing here and is not shown.
    pub fn grants(&self) -> Vec<Grant> {
        let me = doc::hex(&self.me);
        self.saved
            .lock()
            .expect("saved")
            .grants
            .iter()
            .filter(|g| g.at == me)
            .cloned()
            .collect()
    }

    async fn save_grants(&self, change: impl FnOnce(&mut Vec<Grant>)) -> Result<()> {
        let _turn = self.writing.lock().await;
        let mut next = self.saved.lock().expect("saved").clone();
        change(&mut next.grants);
        if next.grants.len() > grants::MAX_GRANTS {
            return Err("This machine holds as many grants as it can".into());
        }
        self.journal.commit(&next).await?;
        *self.saved.lock().expect("saved") = next;
        Ok(())
    }

    /// Lets the member `name` do `operations` here, recorded against its
    /// key, which the roster gives. Nothing leaves this machine.
    pub async fn grant(&self, name: &str, operations: &[String]) -> Result<Grant> {
        let operations = grants::operations(operations)?;
        let key = self.member_key(name)?;
        if key == self.me {
            return Err("This machine needs no grant to itself".into());
        }
        let (at, hex) = (doc::hex(&self.me), doc::hex(&key));
        let mut made = None;
        self.save_grants(|all| {
            let mut grant = all
                .iter()
                .position(|g| g.at == at && g.key == hex)
                .map(|i| all.remove(i))
                .unwrap_or(Grant {
                    at: at.clone(),
                    key: hex.clone(),
                    name: name.into(),
                    operations: Vec::new(),
                });
            grant.name = name.into();
            for o in operations {
                if !grant.operations.contains(&o) {
                    grant.operations.push(o);
                }
            }
            made = Some(grant.clone());
            all.push(grant);
        })
        .await?;
        Ok(made.expect("made"))
    }

    /// Takes `operations` from the member `name`, or every one when none is
    /// named. Found by name in the records, so a removed member's grant can
    /// be taken too.
    pub async fn ungrant(&self, name: &str, operations: &[String]) -> Result<Value> {
        let at = doc::hex(&self.me);
        let key = self.member_key(name).ok().map(|k| doc::hex(&k));
        let mine = |g: &Grant| g.at == at && (g.name == name || Some(&g.key) == key.as_ref());
        if !self.saved.lock().expect("saved").grants.iter().any(mine) {
            return Err(format!("{name} holds no grant here").into());
        }
        self.save_grants(|all| {
            for g in all.iter_mut().filter(|g| mine(g)) {
                if operations.is_empty() {
                    g.operations.clear();
                } else {
                    g.operations.retain(|o| !operations.contains(o));
                }
            }
            all.retain(|g| !g.operations.is_empty());
        })
        .await?;
        Ok(json!({ "ungranted": name, "operations": operations }))
    }

    /// Asks the member `name` for `op` over this machine's link to it. The
    /// member decides from its own grants.
    pub async fn ask(&self, name: &str, op: &str) -> Result<Value> {
        let key = self.member_key(name)?;
        let links = self.links().ok_or("This machine holds no roster")?;
        let answer = links
            .call(key, grants::call(op))
            .await
            .map_err(|e| match e.kind() {
                io::ErrorKind::NotConnected => {
                    format!("{name} is not connected to this machine now")
                }
                _ => format!("{name} did not answer: {e}"),
            })?;
        let value: Value =
            serde_json::from_slice(&answer).map_err(|_| format!("{name} answered nonsense"))?;
        if let Some(e) = value.get("error").and_then(Value::as_str) {
            return Err(format!("{name} refused: {e}").into());
        }
        Ok(value.get("answer").cloned().unwrap_or(Value::Null))
    }
}

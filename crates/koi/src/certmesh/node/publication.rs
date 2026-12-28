//! The keeper commits public issuance evidence before releasing any key.
//! A roster change and its irreversible revocations share one journal write.
use super::*;
use time::OffsetDateTime;
use web::revocation::{self, Issuance};

const LIMIT: usize = 4096;

#[derive(Clone, Default, Serialize, Deserialize)]
pub(super) struct Ledger {
    records: BTreeMap<String, Issuance>,
    #[serde(skip)]
    cache: Option<(i64, Vec<u8>)>,
}

impl Ledger {
    pub(super) fn empty(&self) -> bool {
        self.records.is_empty()
    }
}

impl CertmeshState {
    pub(super) fn reconcile_issuance(&mut self) {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let store = &self.store;
        let Some(roster) = store.current() else {
            return;
        };
        self.publication.records.retain(|_, r| {
            if r.expires <= now {
                return false;
            }
            if r.revoked_at.is_some() {
                return true;
            }
            let id = MachineKeyId(r.member.clone());
            if !store.is_listed(&id)
                || !roster.body.member(&id).is_some_and(|m| {
                    m.admitted_at_ms == r.admitted && sanitize_dns_label(&m.name) == r.label
                })
            {
                r.revoked_at.get_or_insert(now);
                self.peer_issuers.remove(&id);
                if &id == store.own_key_id() {
                    self.machine_authority = None;
                }
            }
            true
        });
        self.publication.cache = None;
    }

    fn publisher(&self) -> Result<String, CertmeshError> {
        let body = &self.store.current().ok_or(CertmeshError::NotFounded)?.body;
        let own = self.store.own_key_id();
        let keeper = body
            .member(own)
            .filter(|m| m.has_duty(Duty::Keeper) && self.store.is_listed(own))
            .ok_or(CertmeshError::NotFounded)?;
        let port = self.pond_port.ok_or_else(|| {
            CertmeshError::Invalid("Web CRL publication requires a LAN Pond listener".into())
        })?;
        let origin = revocation::pond_origin(&sanitize_dns_label(&keeper.name), &body.suffix, port)
            .map_err(web_err)?;
        let root = self
            .web_root
            .as_ref()
            .and_then(|bundle| bundle.publication.as_ref())
            .ok_or(CertmeshError::NotFounded)?;
        Ok(format!(
            "{origin}/.well-known/koi/crl/{}/{}",
            root.root_id,
            revocation::machine_file(own)
        ))
    }
}

impl CertmeshNode {
    pub(crate) fn configure_publication(&self, port: u16) {
        self.state.lock().expect("node state").pond_port = Some(port);
    }

    pub(in crate::certmesh) fn issue_recorded(
        &self,
        guard: &mut CertmeshState,
        target: &MachineKeyId,
    ) -> Result<MachineWebAuthority, CertmeshError> {
        let bundle = guard.web_root.as_ref().ok_or(CertmeshError::NotFounded)?;
        let member = guard
            .store
            .current()
            .and_then(|r| r.body.member(target))
            .filter(|_| guard.store.is_listed(target))
            .ok_or(CertmeshError::NotFounded)?;
        if bundle.publication.is_none() {
            return web::issue_machine_authority(
                bundle,
                &sanitize_dns_label(&member.name),
                web::MACHINE_VALIDITY_DAYS,
            )
            .map_err(web_err);
        }
        let publisher = guard.publisher()?;
        let (auth, record) = revocation::issue(bundle, &publisher, member).map_err(web_err)?;
        let mut next = guard.clone();
        next.reconcile_issuance();
        let records = &mut next.publication.records;
        let file = format!("{}.crl", koi_roster::crypto::hex_encode(&record.serial));
        if records.len() >= LIMIT || records.insert(file, record).is_some() {
            return Err(CertmeshError::Invalid(
                "cannot retain machine CA issuance".into(),
            ));
        }
        if target == next.store.own_key_id() {
            next.machine_authority = Some(auth.clone());
        }
        self.persist_locked(&next)?;
        *guard = next;
        Ok(auth)
    }

    pub(crate) fn web_crl(&self, root: &str, file: &str) -> Result<Option<Vec<u8>>, CertmeshError> {
        let mut state = self.state.lock().expect("node state");
        let Some(bundle) = &state.web_root else {
            return Ok(None);
        };
        let Some(publication) = bundle.publication.as_ref().filter(|p| p.root_id == root) else {
            return Ok(None);
        };
        if file == "root.crl" {
            return Ok(Some(publication.der.clone()));
        }
        let now = OffsetDateTime::now_utc();
        let ts = now.unix_timestamp();
        let ledger = &state.publication;
        if file != revocation::machine_file(state.store.own_key_id()) {
            return Ok(ledger
                .records
                .get(file)
                .filter(|r| r.root_id == root && r.expires > ts)
                .map(|r| r.leaves.clone()));
        }
        if !ledger
            .records
            .values()
            .any(|r| r.root_id == root && r.expires > ts)
        {
            return Ok(None);
        }
        let publisher = state.publisher()?;
        if !state
            .store
            .freshness(self.kernel.now_ms())
            .is_some_and(|f| f.allows_traffic())
        {
            return Err(CertmeshError::Invalid("stale keeper roster".into()));
        }
        if let Some((created, der)) = &ledger.cache
            && (*created..*created + 300).contains(&ts)
        {
            return Ok(Some(der.clone()));
        }
        let der = revocation::machines(
            bundle,
            &publisher,
            ledger.records.values(),
            now.unix_timestamp_nanos() as u64,
        )
        .map_err(web_err)?;
        state.publication.cache = Some((ts, der.clone()));
        Ok(Some(der))
    }
}

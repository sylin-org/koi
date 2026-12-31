//! Publish a complete projection under the authoritative state lock.
use koi_roster::LinkState;
use koi_wire::{Coverage, LinkRow};
use std::collections::HashMap;

pub(super) fn publish(kernel: &crate::kernel::Kernel, guard: &super::node::CertmeshState) {
    let mut links = Vec::new();
    let name_by_key: HashMap<&str, &str> = guard
        .store
        .current()
        .map(|r| {
            r.body
                .members
                .iter()
                .map(|m| (m.key_id.0.as_str(), m.name.as_str()))
                .collect()
        })
        .unwrap_or_default();

    for (peer_id, link) in guard.links.iter() {
        links.push(LinkRow {
            peer_key_id: peer_id.0.clone(),
            peer_name: name_by_key
                .get(peer_id.0.as_str())
                .copied()
                .unwrap_or("unknown")
                .to_owned(),
            state: link.state.as_str().to_owned(),
            address: link
                .address
                .as_ref()
                .map(|a| a.0.clone())
                .unwrap_or_default(),
            address_proven: link.address_proven,
            peer_can_call_us: link.state == LinkState::Joined,
        });
    }

    let knocks = knock_rows(&guard.store, &guard.pending_knocks);
    let _projection = kernel.store().projection();
    let rev = kernel.store().global_rev_counter();
    let (machines, attention) = roster_rows(
        &guard.store,
        &guard.links,
        guard.machine_key.key_id(),
        guard.web_root.is_some() || guard.machine_authority.is_some(),
        kernel.now_ms(),
    );
    kernel.store().set_attention_slice("certmesh", attention);
    kernel
        .store()
        .machines
        .publish_if_changed(machines, Coverage::Available, rev);
    kernel
        .store()
        .links
        .publish_if_changed(links, Coverage::Available, rev);
    kernel
        .store()
        .knocks
        .publish_if_changed(knocks, Coverage::Available, rev);
}

use koi_roster::{
    AdmissionEvidence, AttentionItem, Duty, JoinRequest, LinkTable, MachineKeyId, MeshStore,
};
use koi_wire::{AttentionRow, KnockRow, MachineRow};
use std::collections::BTreeMap;

#[derive(Clone)]
pub(super) struct PendingKnock {
    pub request: JoinRequest,
    pub evidence_kind: AdmissionEvidence,
    pub evidence_summary: String,
    pub received_at_ms: u64,
}

impl PendingKnock {
    pub fn row(&self, collision_warning: String) -> KnockRow {
        KnockRow {
            request_id: self.request.request_id.clone(),
            requested_name: self.request.requested_name.clone(),
            machine_key_id: self.request.machine_key_id.0.clone(),
            address: self
                .request
                .address_hint
                .as_ref()
                .map(|a| a.0.clone())
                .unwrap_or_default(),
            evidence_kind: evidence_kind_str(self.evidence_kind).to_owned(),
            evidence_summary: self.evidence_summary.clone(),
            collision_warning,
            received_at_ms: self.received_at_ms,
        }
    }
}

pub(super) fn knock_rows(
    store: &MeshStore,
    pending: &BTreeMap<String, PendingKnock>,
) -> Vec<KnockRow> {
    pending
        .values()
        .map(|knock| {
            let warning = store
                .current()
                .and_then(|r| {
                    r.body
                        .members
                        .iter()
                        .find(|m| m.name.eq_ignore_ascii_case(&knock.request.requested_name))
                })
                .map(|m| format!("Collides with existing member `{}`", m.name))
                .unwrap_or_default();
            knock.row(warning)
        })
        .collect()
}

pub(super) fn roster_rows(
    store: &MeshStore,
    links: &LinkTable,
    own_id: MachineKeyId,
    web_root_ready: bool,
    now_ms: u64,
) -> (Vec<MachineRow>, Vec<AttentionRow>) {
    let node_state = store.node_state(now_ms, links);
    let node_state_str = match &node_state {
        koi_roster::NodeState::Outside => "outside".to_owned(),
        koi_roster::NodeState::Asking => "asking".to_owned(),
        koi_roster::NodeState::Member => "member".to_owned(),
        koi_roster::NodeState::CutOff { reason } => format!("cut_off:{reason:?}"),
    };
    let web_root_status = if web_root_ready { "ready" } else { "pending" };

    let mut machines = Vec::new();
    if let Some(current) = store.current() {
        for m in store.active_members() {
            let duties = m
                .duties
                .iter()
                .map(|d| match d {
                    Duty::Keeper => "keeper",
                    Duty::GuestIssuer => "guest_issuer",
                    Duty::LanNames => "lan_names",
                })
                .collect::<Vec<_>>()
                .join(", ");
            let is_local = m.key_id == own_id;
            machines.push(MachineRow {
                machine_key_id: m.key_id.0.clone(),
                name: m.name.clone(),
                is_local,
                duties,
                state: if is_local {
                    node_state_str.clone()
                } else {
                    "listed".into()
                },
                web_root_status: web_root_status.into(),
                adopted_epoch: current.body.epoch,
                adopted_number: current.body.number,
            });
        }
    }

    let attention: Vec<AttentionRow> = store
        .attention(now_ms, links)
        .into_iter()
        .enumerate()
        .map(|(i, item)| map_attention_item(i, item))
        .collect();

    (machines, attention)
}

fn evidence_kind_str(kind: AdmissionEvidence) -> &'static str {
    match kind {
        AdmissionEvidence::Recovery => "recovery",
        AdmissionEvidence::Invite => "invite",
        AdmissionEvidence::Fingerprint => "fingerprint",
        AdmissionEvidence::Phrase => "phrase",
        AdmissionEvidence::NameAndAddress => "name_and_address",
    }
}

fn map_attention_item(idx: usize, item: AttentionItem) -> AttentionRow {
    let (code, severity, summary, next_action) = match item {
        AttentionItem::NoKeeper => (
            "no_keeper",
            "warn",
            "Space has no keeper; roster freshness is not enforced.".to_owned(),
            "Assign the Keeper duty to at least one always-on member.".to_owned(),
        ),
        AttentionItem::SingleKeeper => (
            "single_keeper",
            "info",
            "Space has only one keeper; losing it pauses peer trust after the stamp window."
                .to_owned(),
            "Assign a second always-on member as Keeper for redundancy.".to_owned(),
        ),
        AttentionItem::StaleRoster { expired_at_ms } => (
            "stale_roster",
            "danger",
            format!("Roster freshness expired at {expired_at_ms}ms."),
            "Bring a keeper online so it can issue a fresh stamp.".to_owned(),
        ),
        AttentionItem::ClockSkew => (
            "clock_skew",
            "warn",
            "Local clock disagrees with roster timestamps.".to_owned(),
            "Check NTP / system clock synchronization on this machine.".to_owned(),
        ),
        AttentionItem::CutOff { reason } => (
            "cut_off",
            "danger",
            format!("This machine is cut off from the space ({reason:?})."),
            "Reconnect to a keeper or leave and rejoin if this machine was removed.".to_owned(),
        ),
        AttentionItem::WeakEvidenceMembers { names } => (
            "weak_evidence",
            "info",
            format!(
                "Members admitted on name/address evidence only: {}",
                names.join(", ")
            ),
            "Review these members if your LAN is shared.".to_owned(),
        ),
        AttentionItem::RetiredRecoveryAttempted => (
            "retired_recovery",
            "danger",
            "A roster signed under a retired recovery key was offered and rejected.".to_owned(),
            "Verify that every member holds the current checkpoint.".to_owned(),
        ),
        AttentionItem::NearRemovalLimit { remembered, limit } => (
            "near_removal_limit",
            "warn",
            format!("Remembered removals ({remembered}/{limit}) are nearing the limit."),
            "Issue an epoch-starting recovery roster to compact old removals.".to_owned(),
        ),
        AttentionItem::RecoverySheetUnverified => (
            "recovery_sheet_unverified",
            "warn",
            "Recovery sheet has not been spot-checked yet.".to_owned(),
            "Complete the 3-word spot check to confirm your 24-word backup.".to_owned(),
        ),
    };
    AttentionRow {
        attention_id: format!("certmesh:{code}:{idx}"),
        severity: severity.to_owned(),
        category: "certmesh".into(),
        subject: code.to_owned(),
        summary,
        next_action,
    }
}

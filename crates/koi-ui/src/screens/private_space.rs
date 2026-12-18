//! The Certmesh destination.
//!
//! Certmesh is an operator-signed roster (ADR-048). This screen shows what
//! the daemon provides today: the machine state and its reason, the roster
//! it holds, and its links to the other listed machines, or "not a member"
//! when it holds no mesh. While a machine asks to join it shows the phrase
//! and fingerprint its operator may check, and a keeper shows the requests
//! it holds in the open join window. Both are read-only: admission is a
//! signed change, made with `koi certmesh admit`. The attention list says
//! what wants a decision, or that nothing does.

use crate::{operator::CertmeshView, Links, OperatorSnapshot};
use maud::{html, Markup};

fn state_label(state: &str) -> &'static str {
    match state {
        "member" => "Member",
        "cut-off" => "Cut off",
        "asking" => "Asking to join",
        _ => "Not a member",
    }
}

fn short(key: &str) -> &str {
    key.get(..16).unwrap_or(key)
}

pub fn render(operator: Option<&OperatorSnapshot>, _links: Links<'_>) -> Markup {
    let view = operator.and_then(|o| o.certmesh.as_ref());
    html! {
        section #private-space.secondary-page aria-labelledby="private-space-title" {
            div.page-heading { div {
                span.eyebrow { "Identity under your control" }
                h1 #private-space-title data-ui-heading tabindex="-1" { "Certmesh" }
                p { "Machines that trust each other because an operator signed their list." }
            } }
            @match view {
                Some(view) if view.state != "outside" => (mesh(view)),
                Some(view) => section.empty-state.certmesh-outside {
                    h2 { "Not a member" }
                    p { (view.state_reason) }
                    p.muted { "Services remain usable without Certmesh." }
                },
                None => section.empty-state {
                    h2 { "No mesh state to show" }
                    p { "Certmesh is disabled on this machine, or its state is not available here." }
                    p.muted { "Services remain usable without Certmesh." }
                },
            }
        }
    }
}

fn mesh(view: &CertmeshView) -> Markup {
    html! {
        section.certmesh-machine aria-labelledby="certmesh-state" {
            h2 #certmesh-state { (state_label(&view.state)) }
            p.certmesh-reason { (view.state_reason) }
            dl.certmesh-facts {
                @if let (Some(number), Some(epoch)) = (view.number, view.epoch) {
                    dt { "Roster" } dd { "Number " (number) ", epoch " (epoch) }
                }
                @if let Some(reason) = &view.freshness_reason {
                    dt { "Freshness" } dd { (reason) }
                }
                @if view.keeper {
                    dt { "Duty" } dd { "Keeper" }
                }
                @if let Some(key) = &view.key {
                    dt { "Machine key" } dd { code title=(key) { (short(key)) } }
                }
                @if let Some(listener) = &view.listener {
                    dt { "Peer port" } dd { (listener) }
                }
                @if !view.account.is_empty() {
                    dt { "Service account" } dd { (view.account) }
                }
            }
        }
        @if view.state == "member" || view.state == "cut-off" {
            section.certmesh-attention aria-labelledby="certmesh-attention-title" {
                h2 #certmesh-attention-title { "Needs attention" }
                @if view.attention.is_empty() {
                    p.muted { "Nothing: this machine sees a healthy mesh." }
                } @else {
                    ul { @for line in &view.attention { li.certmesh-attention-item { (line) } } }
                }
            }
        }
        @if let Some(joining) = &view.joining {
            section.certmesh-joining aria-labelledby="certmesh-joining-title" {
                h2 #certmesh-joining-title { "Asking to join as " (joining.name) }
                p { "The operator admits this machine with its fingerprint, or with the phrase." }
                dl {
                    dt { "Phrase" } dd { code { (joining.phrase) } }
                    dt { "Fingerprint" } dd { code { (joining.fingerprint) } }
                }
            }
        }
        @if view.window_deadline_ms.is_some() || !view.waiting.is_empty() {
            section.certmesh-waiting aria-labelledby="certmesh-waiting-title" {
                h2 #certmesh-waiting-title { "Waiting to join" }
                @if view.waiting.is_empty() {
                    p.muted { "The join window is open. No machine has asked yet." }
                } @else {
                    p.muted { "Read-only. Admit them with koi certmesh admit, which previews each with its evidence." }
                    table {
                        thead { tr { th { "Name" } th { "From" } th { "Its peer port" } th { "Fingerprint" } th { "Invite" } } }
                        tbody {
                            @for w in &view.waiting {
                                tr.certmesh-waiting-request {
                                    td { (w.name) }
                                    td { (w.from) }
                                    td { @if w.port_answers { "Answers" } @else { "Does not answer" } }
                                    td { code title=(w.fingerprint) { (short(&w.fingerprint)) } }
                                    td { @if w.invite { "Yes" } @else { "No" } }
                                }
                            }
                        }
                    }
                }
            }
        }
        @if !view.protects.is_empty() || !view.can_take_over.is_empty() {
            section.certmesh-protection aria-labelledby="certmesh-protection-title" {
                h2 #certmesh-protection-title { "What protects this mesh" }
                ul { @for line in &view.protects { li { (line) } } }
                @if !view.can_take_over.is_empty() {
                    h3 { "What can take it over" }
                    ul { @for line in &view.can_take_over { li { (line) } } }
                }
            }
        }
        section.certmesh-links aria-labelledby="certmesh-links-title" {
            h2 #certmesh-links-title { "Members and links" }
            @if view.links.is_empty() {
                p.muted { "The roster lists no other machine." }
            } @else {
                table {
                    thead { tr { th { "Member" } th { "Link" } th { "Address" } th { "Calls" } } }
                    tbody {
                        @for link in &view.links {
                            tr.certmesh-link data-state=(link.state) {
                                td { (link.name) " " code title=(link.key) { (short(&link.key)) } }
                                td { (link.state) }
                                td { (link.address.as_deref().unwrap_or("unknown")) }
                                td {
                                    @if !link.answered { "No answer from here. " }
                                    @if link.peer_answered == Some(false) { "It cannot call this machine." }
                                    @if link.answered && link.peer_answered != Some(false) { "Both ways" }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

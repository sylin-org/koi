//! The Certmesh destination.
//!
//! Certmesh is an operator-signed roster (ADR-048). This screen shows what
//! the daemon provides today: the machine state and its reason, the roster
//! it holds, and its links to the other listed machines, or "not a member"
//! when it holds no mesh. Founding and joining arrive in a later phase.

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

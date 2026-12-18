//! The Certmesh destination.
//!
//! Certmesh is being rebuilt as an operator-signed roster (ADR-048). This
//! screen shows only what that build provides, and it provides no mesh state
//! to show yet.

use crate::{Links, OperatorSnapshot};
use maud::{html, Markup};

pub fn render(_operator: Option<&OperatorSnapshot>, _links: Links<'_>) -> Markup {
    html! {
        section #private-space.secondary-page aria-labelledby="private-space-title" {
            div.page-heading { div {
                span.eyebrow { "Identity under your control" }
                h1 #private-space-title data-ui-heading tabindex="-1" { "Certmesh" }
                p { "Machines that trust each other because an operator signed their list." }
            } }
            section.empty-state {
                h2 { "No mesh on this machine" }
                p { "This build of Koi does not found or join a mesh yet." }
                p.muted { "Services remain usable without Certmesh." }
            }
        }
    }
}

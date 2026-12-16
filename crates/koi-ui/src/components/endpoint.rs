use crate::{catalog_view::Target, EndpointActions};
use koi_common::service::{OpenPolicy, Service};
use maud::{html, Markup};

/// Rows and the chooser use the same controls and selection identity.
pub fn controls(
    service: &Service,
    target: &Target<'_>,
    adapter: EndpointActions,
    row: bool,
) -> Markup {
    let endpoint = target.endpoint;
    let address = &target.address;
    let key = if row { "row" } else { "detail" };
    let operator = matches!(adapter, EndpointActions::Native | EndpointActions::Browser);
    html! {
        @if target.open && adapter == EndpointActions::OpenOnly {
            a.button.endpoint-open href=(address) target="_blank" rel="noopener noreferrer"
                aria-label=(format!("Open {address}")) { "Open" }
        } @else if target.open && operator {
            button.button.endpoint-open type="button" data-ui-endpoint="open"
                data-service-id=(service.id) data-endpoint-id=(endpoint.id) data-generation=(&endpoint.generation)
                data-focus-key=(format!("{key}:open:{}", endpoint.generation))
                aria-label=(format!("Open {address}")) { "Open" }
        }
        @if target.copy && operator && (!row || !target.open) {
            button.button.endpoint-copy type="button" data-ui-endpoint="copy"
                data-service-id=(service.id) data-endpoint-id=(endpoint.id) data-generation=(&endpoint.generation)
                data-focus-key=(format!("{key}:copy:{}", endpoint.generation))
                aria-label=(format!("Copy {address}")) { @if row { "Copy" } @else { "Copy address" } }
        }
    }
}

pub fn open_reason(policy: OpenPolicy) -> &'static str {
    match policy {
        OpenPolicy::NonWeb => "This protocol needs its own client.",
        OpenPolicy::Api => "This endpoint serves an API.",
        OpenPolicy::Ambiguous => {
            "Conflicting service identities. Check the source before connecting."
        }
        OpenPolicy::MissingInterface => "This link-local address needs a network interface.",
        OpenPolicy::InvalidAddress | OpenPolicy::Allowed => {
            "This address cannot be opened in a browser."
        }
    }
}

use crate::catalog_view::{
    check_kind_label, check_result_label, condition_label, display_name, host_name, observer_label,
    Target,
};
use crate::{components::endpoint, EndpointActions, Links, UiState};
use koi_common::service::{
    AvailableAction, CatalogSnapshot, CheckEvidence, Observation, ObservationState, Service,
    ServiceCondition, TransportEncryption,
};
use maud::{html, Markup};

pub fn render(
    catalog: &CatalogSnapshot,
    service: &Service,
    state: &UiState,
    links: Links<'_>,
) -> Markup {
    let can_favorite = links.preference_actions
        && service
            .available_actions
            .contains(&AvailableAction::Favorite);
    let can_alias = links.preference_actions
        && service
            .available_actions
            .contains(&AvailableAction::SetFriendlyAlias);
    html! {
        dialog #service-details .service-details open aria-labelledby="details-title" tabindex="-1" data-origin-key=(format!("service:{}", service.id)) {
            header.details-header {
                div {
                    span.eyebrow { "Service details" }
                    h2 #details-title data-ui-dialog-heading tabindex="-1" { (display_name(service)) }
                }
                a.icon-button.close-details href=(state.selecting(None).href()) data-ui-link data-restore-focus="origin" data-focus-key="close-details" aria-label="Close service details" { span aria-hidden="true" { "×" } }
            }
            div.details-body {
                section.detail-section {
                    h3 { @if service.endpoints.len() > 1 { "Choose an address" } @else { "Endpoint" } }
                    @if matches!(links.endpoint_actions, EndpointActions::Browser | EndpointActions::Native) {
                        p.endpoint-feedback role="status" {}
                    }
                    @if service.endpoints.is_empty() {
                        p.muted { "No current endpoint is supplied for this service." }
                    } @else {
                        ul.endpoint-list {
                            @for endpoint in &service.endpoints {
                                li {
                                    @let target = Target::new(service, endpoint);
                                    div.endpoint-heading {
                                        code { (&target.address) }
                                        @if links.endpoint_actions != EndpointActions::None {
                                            div.endpoint-actions { (endpoint::controls(service, &target, links.endpoint_actions, false)) }
                                        }
                                        @if !target.open { p.muted { (endpoint::open_reason(endpoint.actions.open)) } }
                                    }
                                    details.endpoint-facts id=(format!("facts-{}", endpoint.id)) {
                                        summary { "Address details" }
                                        dl.detail-facts {
                                            dt { "Endpoint ID" } dd { (endpoint.id.as_str()) }
                                            dt { "Transport" } dd {
                                                @match endpoint.transport_encryption {
                                                    TransportEncryption::Tls => "TLS advertised; client trust not established",
                                                    TransportEncryption::None => "Unencrypted",
                                                    TransportEncryption::Unknown => "Unknown",
                                                }
                                            }
                                            @if let Some(name) = &endpoint.expected_service_name { dt { "Expected name" } dd { (name) } }
                                            @if let Some(scope) = &endpoint.network_scope {
                                                dt { "Network scope" } dd { (format!("{:?}", scope.classification)) }
                                                @if let Some(interface) = &scope.interface { dt { "Observing interface" } dd { (interface) } }
                                            }
                                        }
                                    }
                                    @for check in endpoint.reachability.iter().chain(endpoint.client_tls.iter()) {
                                        @if !service.checks.contains(check) { (evidence(check, catalog)) }
                                    }
                                }
                            }
                        }
                    }
                }
                section.detail-section {
                    h3 { "At a glance" }
                    dl.detail-facts {
                        dt { "Host" } dd { (host_name(catalog, service)) }
                        dt { "State" } dd { (condition_label(service.condition)) }
                    }
                    @if service.favorite { span.pill { "Favorite" } }
                    @if service.local_only { span.pill { "Local only" } }
                    @if can_favorite {
                        button.button.favorite-toggle type="button"
                            data-ui-favorite=(if service.favorite { "false" } else { "true" })
                            data-service-id=(service.id.as_str())
                            data-focus-key=(format!("favorite:{}", service.id))
                            aria-pressed=(if service.favorite { "true" } else { "false" }) {
                            @if service.favorite { "Remove favorite" } @else { "Add favorite" }
                        }
                    }
                    @if can_alias {
                        form.alias-form data-ui-alias-form data-service-id=(service.id.as_str()) {
                            label for="friendly-alias" { "Friendly name" }
                            div.alias-controls {
                                input #friendly-alias type="text" maxlength="160"
                                    value=(service.alias.as_deref().unwrap_or_default())
                                    placeholder=(service.display_name.as_str())
                                    data-ui-alias
                                    data-focus-key=(format!("alias:{}", service.id))
                                    aria-describedby="friendly-alias-help";
                                button.button type="submit" { "Save name" }
                            }
                            p #friendly-alias-help .muted { "Leave blank to use the discovered name." }
                        }
                    }
                    @if service.condition == ServiceCondition::Responding {
                        p.info-note { "A check from an observing Koi installation passed. See its type and target below; access from your browser has not been verified here." }
                    }
                    @if let Some(ambiguity) = &service.ambiguity {
                        p.info-note { (ambiguity.reason) }
                        @if !ambiguity.candidates.is_empty() { ul { @for candidate in &ambiguity.candidates { li { (candidate) } } } }
                    }
                    @if let Some(last) = &service.last_known {
                        p.muted { "Last seen " time datetime=(last.last_seen.to_rfc3339()) { (last.last_seen.format("%Y-%m-%d %H:%M:%S UTC")) } ". Saved context is not a current endpoint." }
                    }
                }
                section.detail-section {
                    h3 { "Checks" }
                    @if service.checks.is_empty() { p.muted { "No service checks are available in this snapshot." } }
                    @for check in &service.checks { (evidence(check, catalog)) }
                }
                section.detail-section {
                    h3 { "Discovery evidence" }
                    @if service.observations.is_empty() { p.muted { "No discovery observations are available in this snapshot." } }
                    @for observation in service.observations.iter().filter(|o| o.state == ObservationState::Current) {
                        (source(observation))
                    }
                    @if service.observations.iter().any(|o| o.state != ObservationState::Current) {
                        details.observation-history {
                            summary { "Previous observations" }
                            @for observation in service.observations.iter().filter(|o| o.state != ObservationState::Current) {
                                (source(observation))
                            }
                        }
                    }
                }
                details.identity-details {
                    summary { "Identity details" }
                    dl.detail-facts {
                        dt { "Service ID" } dd { code { (service.id.as_str()) } }
                        dt { "Host ID" } dd { code { (service.device_id.as_str()) } }
                        @if let Some(device) = catalog.devices.iter().find(|device| device.id == service.device_id) {
                            dt { "Observed host names" }
                            dd { @for name in &device.names { p { (name.value) } } }
                        }
                    }
                }
            }
        }
    }
}

fn source(observation: &Observation) -> Markup {
    html! {
        article.evidence-item {
            h4 { (observation.provider) " · "
                @match observation.state {
                    ObservationState::Current => "Current",
                    ObservationState::Withdrawn => "Withdrawn",
                    ObservationState::SourceUnavailable => "Source unavailable",
                    ObservationState::Stale => "Stale",
                }
            }
            dl.detail-facts {
                dt { "Source" } dd { (observation.source) }
                dt { "Generation" } dd { (observation.source_generation) }
                dt { "Observer" } dd { (observer_label(observation.observer_installation_id.as_str())) }
                dt { "Observed since" } dd { time datetime=(observation.observed_at.to_rfc3339()) { (observation.observed_at.format("%Y-%m-%d %H:%M:%S UTC")) } }
                @if let Some(until) = observation.valid_until {
                    dt { "Retained until" } dd { time datetime=(until.to_rfc3339()) { (until.format("%Y-%m-%d %H:%M:%S UTC")) } }
                }
            }
        }
    }
}

fn evidence(check: &CheckEvidence, catalog: &CatalogSnapshot) -> Markup {
    html! {
        article.evidence-item {
            h4 { (check_kind_label(check.kind)) " · " (check_result_label(check.result)) }
            @if !check.is_current_at(catalog.generated_at) { p.info-note { "Expired at snapshot time" } }
            dl.detail-facts {
                dt { "Observer" } dd { (observer_label(&check.observer)) }
                dt { "Target" } dd { (check.target) }
                dt { "Checked" } dd { time datetime=(check.checked_at.to_rfc3339()) { (check.checked_at.format("%Y-%m-%d %H:%M:%S UTC")) } }
                @if let Some(until) = check.valid_until {
                    dt { "Valid until" } dd { time datetime=(until.to_rfc3339()) { (until.format("%Y-%m-%d %H:%M:%S UTC")) } }
                }
                dt { "Reason" } dd { (check.reason_code) }
                @if let Some(client) = &check.client_identity { dt { "Client" } dd { (client) } }
            }
            @if let Some(detail) = &check.detail { p { (detail) } }
        }
    }
}

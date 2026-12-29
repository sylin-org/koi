//! Explain selected HTTPS routes from the same snapshot used for routing.
//! Ordinary queries do no DNS, socket or filesystem I/O.
mod check;
use super::https::{HttpsInfoResponse, HttpsPondHandle};
use crate::kernel::{
    Kernel,
    grant::{CallerContext, Role},
};
pub(super) use check::{CheckError, active};
use koi_wire::ObservationState;
use koi_wire::{ExplainStep, Explanation, StepStatus};
use std::net::{IpAddr, SocketAddr};

/// Reduce a pasted URL to its authority before forwarding it to the daemon.
/// An omitted URL port means 443. A bare hostname accepts the configured port.
pub(super) fn target(input: &str) -> Result<&str, &'static str> {
    let input = input.trim();
    if input.starts_with("ep:") || input.starts_with("svc:") {
        return Ok(input);
    }
    if let Some((scheme, rest)) = input.split_once("://") {
        if !scheme.eq_ignore_ascii_case("https") {
            return Err("Expected an HTTPS URL.");
        }
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        if parse_authority(authority).is_none() {
            return Err("Expected an HTTPS hostname without credentials.");
        }
        return Ok(&input[..scheme.len() + 3 + authority.len()]);
    }
    Ok(input)
}

fn parse_authority(input: &str) -> Option<(&str, Option<u16>)> {
    let (host, port) = match input.split_once(':') {
        None => (input, None),
        Some((host, port)) if port.bytes().all(|b| b.is_ascii_digit()) => {
            (host, Some(port.parse::<u16>().ok()?))
        }
        _ => return None,
    };
    let host = host.strip_suffix('.').unwrap_or(host);
    if port == Some(0)
        || !host.contains('.')
        || host.len() > 253
        || host.split('.').any(|l| {
            l.is_empty()
                || l.len() > 63
                || l.starts_with('-')
                || l.ends_with('-')
                || !l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return None;
    }
    Some((host, port))
}

#[derive(PartialEq, Eq)]
pub(super) struct Route<'a> {
    pub host: &'a str,
    pub port: u16,
    pub address: IpAddr,
    local: bool,
    loopback_only: bool,
    builtin: bool,
    service: Option<&'a str>,
    endpoint: Option<&'a str>,
}

pub(super) fn select<'a>(info: &'a HttpsInfoResponse, input: &str) -> Option<Route<'a>> {
    let (scheme, authority) = match input.split_once("://") {
        Some((s, authority)) if s.eq_ignore_ascii_case("https") => (true, authority),
        Some(_) => return None,
        None => (false, input),
    };
    let (host, port) = parse_authority(authority)?;
    let requested = port.or(scheme.then_some(443));
    let matches = |p| requested.is_none_or(|requested| requested == p);
    if info.active
        && let Some(row) = info
            .routes
            .iter()
            .find(|r| r.fqdn.eq_ignore_ascii_case(host))
    {
        let bind: SocketAddr = info.listen_addr.as_ref()?.parse().ok()?;
        let address = if bind.ip().is_unspecified() {
            super::normalize_loopback(bind).ip()
        } else {
            bind.ip()
        };
        return matches(bind.port()).then_some(Route {
            host: &row.fqdn,
            port: bind.port(),
            address,
            local: true,
            loopback_only: row.loopback_only,
            builtin: row.source == "builtin",
            service: row.service_id.as_deref(),
            endpoint: row.endpoint_id.as_deref(),
        });
    }
    let row = info
        .mesh_routes
        .iter()
        .find(|r| r.fqdn.eq_ignore_ascii_case(host) && matches(r.port))?;
    Some(Route {
        host: &row.fqdn,
        port: row.port,
        address: row.address.parse().ok()?,
        local: false,
        loopback_only: false,
        builtin: false,
        service: row.service_id.as_deref(),
        endpoint: row.endpoint_id.as_deref(),
    })
}

pub(super) fn explain(
    kernel: &Kernel,
    caller: &CallerContext,
    pond: Option<&HttpsPondHandle>,
    input: &str,
) -> Explanation {
    let Ok(name) = target(input) else {
        return Explanation {
            endpoint_ids: Vec::new(),
            target: "HTTPS route".into(),
            found: false,
            verdict: "Invalid HTTPS target.".into(),
            steps: vec![],
            next_action: Some("Use a hostname or HTTPS URL without credentials.".into()),
        };
    };
    if matches!(caller.role(), Role::Operator | Role::AgentRead)
        && !name.starts_with("ep:")
        && !name.starts_with("svc:")
        && name.contains('.')
        && let Some(pond) = pond
    {
        let info = pond.info();
        if let Some(route) = select(&info, name) {
            return route
                .describe(kernel, caller, &info)
                .unwrap_or_else(|| Explanation {
                    endpoint_ids: Vec::new(),
                    target: name.into(),
                    found: false,
                    verdict: "No visible endpoint for this hostname.".into(),
                    steps: Vec::new(),
                    next_action: None,
                });
        }
    }
    kernel.explain(caller, name)
}

impl Route<'_> {
    fn describe(
        &self,
        kernel: &Kernel,
        caller: &CallerContext,
        info: &HttpsInfoResponse,
    ) -> Option<Explanation> {
        // Authenticated gossip can carry a route without any mDNS endpoint.
        // Do not invent endpoint IDs or bypass scoped endpoint visibility.
        let gossip = !self.local
            && self.service.is_none()
            && self.endpoint.is_none()
            && check::eligible(kernel, info, self);
        let mut answer = if (self.builtin || gossip) && caller.network_scope().is_none() {
            Explanation {
                endpoint_ids: Vec::new(),
                target: self.host.into(),
                found: true,
                verdict: if gossip {
                    "Joined peer advertised this HTTPS route. Client reachability is untested."
                } else {
                    "Koi HTTPS listener active. Client reachability is untested."
                }
                .into(),
                steps: Vec::new(),
                next_action: None,
            }
        } else {
            kernel.explain_selected_endpoint(caller, self.service?, self.endpoint?)?
        };
        answer.target = self.host.to_owned();
        let kind = if self.loopback_only {
            "Local-only"
        } else if self.local {
            "Local"
        } else {
            "Remote"
        };
        let address = SocketAddr::new(self.address, self.port);
        answer.steps.insert(
            0,
            ExplainStep {
                observation: Some(ObservationState::Advertised),
                last_observed_ms: None,
                age_ms: None,
                layer: "route".into(),
                status: StepStatus::Ok,
                observer: "koi.https".into(),
                detail: format!("{kind} HTTPS route for {} via {address}.", self.host),
            },
        );
        if !self.local && caller.network_scope().is_none() {
            let records = kernel.store().dns_records.snapshot();
            let ips: Vec<_> = records
                .rows
                .iter()
                .filter(|row| {
                    row.fqdn
                        .trim_end_matches('.')
                        .eq_ignore_ascii_case(self.host)
                        && matches!(row.rtype.as_str(), "A" | "AAAA")
                })
                .map(|row| row.value.as_str())
                .collect();
            let status = if ips.is_empty() {
                StepStatus::Unknown
            } else if ips
                .iter()
                .all(|ip| ip.parse::<IpAddr>().ok() == Some(self.address))
            {
                StepStatus::Ok
            } else {
                StepStatus::Warn
            };
            let detail = if ips.is_empty() {
                "No address in the Koi DNS table.".into()
            } else {
                format!("Koi DNS records for {}: {}.", self.host, ips.join(", "))
            };
            answer.steps.insert(
                1,
                ExplainStep {
                    observation: None,
                    last_observed_ms: None,
                    age_ms: None,
                    layer: "dns".into(),
                    status,
                    observer: "koi.dns".into(),
                    detail,
                },
            );
        }
        if caller.network_scope().is_none() {
            let trust = &info.system_trust;
            let (status, detail) = if trust.split_dns_method == "off" {
                (StepStatus::Ok, "OS DNS disabled by policy.".into())
            } else if trust.split_dns_configured {
                (
                    StepStatus::Ok,
                    format!(
                        "OS resolver reconciliation succeeded via {}.",
                        trust.split_dns_method
                    ),
                )
            } else if trust.auto_trust_enabled && !trust.is_elevated {
                (
                    StepStatus::Warn,
                    "OS resolver configuration pending. This daemon lacks elevation.".into(),
                )
            } else if trust.auto_trust_enabled {
                (
                    StepStatus::Warn,
                    format!(
                        "OS resolver reconciliation pending ({}). Check managed hosts or split DNS, including systemd-resolved on Linux. Retry follows a failed update.",
                        trust.split_dns_method
                    ),
                )
            } else {
                (
                    StepStatus::Unknown,
                    "Automatic OS resolver configuration is disabled. Check local DNS manually."
                        .into(),
                )
            };
            answer.steps.insert(
                1,
                ExplainStep {
                    layer: "resolver".into(),
                    status,
                    detail,
                    observer: "koi.platform".into(),
                    observation: None,
                    last_observed_ms: None,
                    age_ms: None,
                },
            );
            answer.steps.push(ExplainStep{
                layer:"client_trust".into(), status:StepStatus::Warn, observer:"koi.https".into(),
                detail:"Machine authorities expire within 48 hours. Schannel needs signed revocation lists from the founding and issuing keepers. Check the chain for distribution points and verify Pond access.".into(),
                observation:None,last_observed_ms:None,age_ms:None,
            });
        }
        if !self.local
            && answer
                .steps
                .iter()
                .any(|s| s.layer == "readiness" && s.status == StepStatus::Waiting)
        {
            answer.next_action = Some(format!(
                "Run koi explain --check {} to compare system DNS and test ordinary HTTPS.",
                self.host
            ));
        }
        Some(answer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::surfaces::https::select_verified_mesh_routes;
    use koi_wire::{
        ExposurePolicy, Lifetime, Locality, OfferSpec, ReadinessMode, ReplaceOffersRequest,
    };

    #[test]
    fn urls_strip_sensitive_suffixes_and_require_a_valid_https_authority() {
        assert_eq!(
            target("HTTPS://DEMO.peer.internal:8443/a?key=value#token").unwrap(),
            "HTTPS://DEMO.peer.internal:8443"
        );
        for input in [
            "https://user:pass@demo.peer.internal",
            "https://a..internal",
            "http://demo.peer.internal",
            "https://demo.peer.internal:0",
            "https://demo.peer.internal:65536",
            "https://demo.peer.internal\\other",
        ] {
            assert!(target(input).is_err(), "{input}");
        }
    }

    #[test]
    fn gossip_only_diagnostics_require_live_proof_and_an_unscoped_reader() {
        let kernel = Kernel::new();
        let op = CallerContext::local_operator();
        let info = HttpsInfoResponse {
            active: true,
            mesh_routes: vec![crate::surfaces::https::MeshRouteRow {
                prefix: "demo".into(),
                machine: "peer".into(),
                fqdn: "demo.peer.internal".into(),
                url: "https://demo.peer.internal".into(),
                address: "192.0.2.7".into(),
                port: 443,
                service_id: None,
                endpoint_id: None,
            }],
            ..Default::default()
        };
        let route = select(&info, "demo.peer.internal").unwrap();
        let store = kernel.store();
        for proven in [false, true, false] {
            store.links.publish_if_changed(
                vec![koi_wire::LinkRow {
                    peer_key_id: "key".into(),
                    peer_name: "peer".into(),
                    state: "joined".into(),
                    address: "192.0.2.7:5642".into(),
                    address_proven: proven,
                    peer_can_call_us: true,
                }],
                koi_wire::Coverage::Available,
                store.global_rev_counter(),
            );
            let answer = route.describe(&kernel, &op, &info);
            assert_eq!(answer.is_some(), proven);
            assert!(answer.is_none_or(|a| a.endpoint_ids.is_empty()));
            assert!(
                route
                    .describe(
                        &kernel,
                        &CallerContext::scoped_reader("agent", "lan"),
                        &info
                    )
                    .is_none()
            );
        }
    }

    #[test]
    fn remote_route_uses_only_the_selected_visible_endpoint() {
        let kernel = Kernel::new();
        let op = CallerContext::local_operator();
        let offer = OfferSpec {
            stable_id: "route".into(),
            generation: "v1".into(),
            service_name: "demo--peer".into(),
            kind: "_koi-route._tcp".into(),
            host: "peer.local".into(),
            address: "192.0.2.7".into(),
            port: 443,
            locality: Locality::Lan,
            network_scope: "lan".into(),
            scheme: String::new(),
            project: String::new(),
            exposure: ExposurePolicy::LocalOnly,
            lifetime: Lifetime::Session,
            lease_ttl_ms: None,
            readiness: ReadinessMode::Declared,
            origin: "mdns".into(),
        };
        kernel
            .replace_offers(
                &op,
                ReplaceOffersRequest {
                    owner: "mdns".into(),
                    offers: vec![offer],
                },
            )
            .unwrap();
        let mut info = HttpsInfoResponse {
            active: true,
            mesh_routes: select_verified_mesh_routes(
                "internal",
                &["peer".to_owned()].into(),
                &kernel.store().offers.snapshot().rows,
            ),
            ..Default::default()
        };
        info.system_trust.auto_trust_enabled = true;
        info.system_trust.is_elevated = true;
        info.system_trust.split_dns_method = "retrying".into();
        let name = "demo.peer.internal";
        let route = select(&info, name).unwrap();
        assert!(select(&info, "demo.peer.internal:8443").is_none());
        assert!(select(&info, "demo.peer-2.internal").is_none());
        assert!(select(&info, "demo.peer.internal.extra").is_none());
        assert!(select(&info, "demo.peer.internal.").is_some());
        let answer = route.describe(&kernel, &op, &info).unwrap();
        let reader = op.narrow_for_mcp(None).unwrap();
        assert_eq!(answer, route.describe(&kernel, &reader, &info).unwrap());
        assert!(answer.steps.iter().any(|s| s.layer == "resolver"
            && s.status == StepStatus::Warn
            && s.detail.contains("retrying")));
        assert!(
            answer
                .steps
                .iter()
                .any(|s| s.layer == "client_trust" && s.detail.contains("Schannel"))
        );
        assert!(!check::eligible(&kernel, &info, &route));
        assert!(answer.found && answer.verdict.starts_with("Readiness unknown"));
        assert!(
            answer
                .steps
                .iter()
                .any(|s| s.layer == "route" && s.detail.contains("192.0.2.7:443"))
        );
        assert!(
            route
                .describe(
                    &kernel,
                    &CallerContext::scoped_reader("agent", "other"),
                    &info
                )
                .is_none()
        );
        let limited = route
            .describe(
                &kernel,
                &CallerContext::scoped_reader("agent", "lan"),
                &info,
            )
            .unwrap();
        assert!(!limited.steps.iter().any(|s| s.layer == "dns"));
        kernel
            .replace_offers(
                &op,
                ReplaceOffersRequest {
                    owner: "mdns".into(),
                    offers: vec![],
                },
            )
            .unwrap();
        assert!(route.describe(&kernel, &op, &info).is_none());
    }
}

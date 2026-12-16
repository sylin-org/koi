//! One HTTP(S) address parser for catalog policy and final dispatch.
use super::{
    Endpoint, EndpointId, NetworkClassification, OpenPolicy, Service, ServiceCondition, ServiceKind,
};
use url::{Host, Url};

impl Service {
    pub fn has_current_identity(&self) -> bool {
        !matches!(
            self.condition,
            ServiceCondition::Absent | ServiceCondition::Stale | ServiceCondition::Ambiguous
        )
    }
}

fn missing_interface(endpoint: &Endpoint) -> bool {
    endpoint.network_scope.as_ref().is_some_and(|scope| {
        scope.classification == NetworkClassification::LinkLocal && scope.interface.is_none()
    })
}

impl OpenPolicy {
    pub fn assess(endpoint: &Endpoint, kind: &ServiceKind) -> Self {
        if *kind == ServiceKind::Api {
            Self::Api
        } else if !matches!(endpoint.scheme.as_str(), "http" | "https") {
            Self::NonWeb
        } else if missing_interface(endpoint) {
            Self::MissingInterface
        } else if BrowserDestination::from_address(endpoint).is_none() {
            Self::InvalidAddress
        } else {
            Self::Allowed
        }
    }
}

/// Parsed HTTP(S), with neither URL credentials nor ambiguous authority syntax.
/// This proves URL shape only, never reachability, server identity or TLS trust.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserDestination(Url);

impl BrowserDestination {
    pub fn parse(value: &str) -> Option<Self> {
        if value
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
        {
            return None;
        }
        // Url::parse intentionally repairs forms such as http:host. At an Open
        // boundary require an explicit authority, not a parser's repair guess.
        let (scheme, rest) = value.split_once("://")?;
        if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
            return None;
        }
        let authority = rest.split(['/', '?', '#']).next()?;
        if authority.is_empty() || authority.contains('@') {
            return None;
        }
        let url = Url::parse(value).ok()?;
        if !url.username().is_empty() || url.password().is_some() || url.port() == Some(0) {
            return None;
        }
        match url.host()? {
            Host::Ipv4(ip) if ip.is_unspecified() => return None,
            Host::Ipv6(ip) if ip.is_unspecified() => return None,
            _ => {}
        }
        Some(Self(url))
    }

    /// Recheck both the catalog decision and the address at the opening boundary.
    pub fn for_service(service: &Service, endpoint_id: &EndpointId) -> Option<Self> {
        let endpoint = service.endpoints.iter().find(|e| e.id == *endpoint_id)?;
        Self::for_endpoint(service, endpoint)
    }

    pub fn for_endpoint(service: &Service, endpoint: &Endpoint) -> Option<Self> {
        if !service.has_current_identity()
            || service.kind == ServiceKind::Api
            || endpoint.generation.is_empty()
            || endpoint.actions.open != OpenPolicy::Allowed
        {
            return None;
        }
        Self::from_address(endpoint)
    }

    fn from_address(endpoint: &Endpoint) -> Option<Self> {
        if !matches!(endpoint.scheme.as_str(), "http" | "https")
            || endpoint.port == 0
            || missing_interface(endpoint)
        {
            return None;
        }
        // Hosts arrive as evidence, not URL authority strings. Reject userinfo,
        // appended paths/ports, escapes and scoped IPv6 unsupported by browsers.
        let host = &endpoint.host;
        if host.is_empty()
            || host
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || "@/?#\\%".contains(c))
        {
            return None;
        }
        let host = if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
            format!("[{ip}]")
        } else {
            host.clone()
        };
        let host = Host::parse(&host).ok()?;
        let mut destination = Self::parse(&format!(
            "{}://{}:{}/",
            endpoint.scheme, host, endpoint.port
        ))?;
        if let Some(path) = endpoint.path.as_deref().filter(|path| !path.is_empty()) {
            if !path.starts_with('/')
                || path.starts_with("//")
                || path.chars().any(|c| c.is_control() || c == '\\')
            {
                return None;
            }
            let (path_query, fragment) = path
                .split_once('#')
                .map_or((path, None), |(p, f)| (p, Some(f)));
            let (path, query) = path_query
                .split_once('?')
                .map_or((path_query, None), |(p, q)| (p, Some(q)));
            destination.0.set_path(path);
            destination.0.set_query(query);
            destination.0.set_fragment(fragment);
        }
        Some(destination)
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

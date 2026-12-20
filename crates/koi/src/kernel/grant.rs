use koi_wire::Source;
use linqr_wire::{WireFilter, WireOp};
use serde_json::Value;

/// Coarse role determining which sources and mutations a caller may access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Local operator with full read and mutation access.
    Operator,
    /// Scoped workload adapter or application (e.g., Docker/Podman/K8s bridge).
    Workload,
    /// Agent-facing read + explain + prepare surface (MCP). Never approves trust.
    AgentRead,
    /// Unauthenticated LAN read-only view (Pond): mDNS-derived public rows only.
    PondReadOnly,
}

/// Authenticated caller context constructed at the transport edge.
///
/// Every query, watch, stream, and mutation executes under a `CallerContext`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallerContext {
    pub principal: String,
    pub role: Role,
    /// Optional mandatory `network_scope` restriction sealed onto all queries.
    pub network_scope: Option<String>,
    /// Optional owner prefix this caller is permitted to mutate via `replace_offers`.
    pub allowed_owner_prefix: Option<String>,
}

impl CallerContext {
    pub fn local_operator() -> Self {
        Self {
            principal: "local-operator".into(),
            role: Role::Operator,
            network_scope: None,
            allowed_owner_prefix: None,
        }
    }

    pub fn scoped_reader(principal: impl Into<String>, network_scope: impl Into<String>) -> Self {
        Self {
            principal: principal.into(),
            role: Role::AgentRead,
            network_scope: Some(network_scope.into()),
            allowed_owner_prefix: None,
        }
    }

    pub fn workload(
        principal: impl Into<String>,
        owner_prefix: impl Into<String>,
        network_scope: Option<String>,
    ) -> Self {
        Self {
            principal: principal.into(),
            role: Role::Workload,
            network_scope,
            allowed_owner_prefix: Some(owner_prefix.into()),
        }
    }

    pub fn pond_read_only() -> Self {
        Self {
            principal: "pond-lan-viewer".into(),
            role: Role::PondReadOnly,
            network_scope: Some("lan".into()),
            allowed_owner_prefix: None,
        }
    }

    /// Returns whether this caller may read the given fact table at all.
    pub fn can_read(&self, source: Source) -> bool {
        match self.role {
            Role::Operator | Role::AgentRead => true,
            Role::Workload => matches!(
                source,
                Source::Services
                    | Source::Endpoints
                    | Source::Evidence
                    | Source::Offers
                    | Source::MdnsRecords
                    | Source::DnsRecords
                    | Source::UdpBindings
                    | Source::Views
            ),
            Role::PondReadOnly => matches!(
                source,
                Source::Services | Source::Endpoints | Source::MdnsRecords
            ),
        }
    }

    /// Returns whether this caller may mutate offers owned by `owner`.
    pub fn can_mutate_owner(&self, owner: &str) -> bool {
        match self.role {
            Role::Operator => true,
            Role::Workload => self
                .allowed_owner_prefix
                .as_deref()
                .is_some_and(|prefix| owner == prefix || owner.starts_with(prefix)),
            Role::AgentRead | Role::PondReadOnly => false,
        }
    }

    /// Returns whether this caller may submit attributed readiness evidence.
    pub fn can_report_evidence(&self) -> bool {
        matches!(self.role, Role::Operator | Role::Workload)
    }

    /// Seals mandatory row-level authorization predicates onto `user_filter`
    /// *before* filtering, sorting, counting, or paging runs.
    pub fn seal_filter(
        &self,
        source: Source,
        user_filter: Option<WireFilter>,
    ) -> Option<WireFilter> {
        let mut guards = Vec::new();

        if let Some(scope) = &self.network_scope
            && source_has_network_scope(source)
        {
            guards.push(eq_filter("network_scope", Value::String(scope.clone())));
        }

        if self.role == Role::PondReadOnly
            && matches!(source, Source::Services | Source::Endpoints)
        {
            guards.push(eq_filter("origin", Value::String("mdns".into())));
        }

        if self.role == Role::Workload
            && source == Source::Offers
            && let Some(prefix) = &self.allowed_owner_prefix
        {
            guards.push(WireFilter::Predicate {
                field: "owner".into(),
                op: WireOp::StartsWith,
                value: Some(Value::String(prefix.clone())),
            });
        }

        if guards.is_empty() {
            return user_filter;
        }
        if let Some(f) = user_filter {
            guards.push(f);
        }
        if guards.len() == 1 {
            guards.pop()
        } else {
            Some(WireFilter::And { and: guards })
        }
    }
}

fn source_has_network_scope(source: Source) -> bool {
    matches!(
        source,
        Source::Services
            | Source::Endpoints
            | Source::Evidence
            | Source::Offers
            | Source::MdnsRecords
            | Source::UdpBindings
    )
}

fn eq_filter(field: &str, value: Value) -> WireFilter {
    WireFilter::Predicate {
        field: field.into(),
        op: WireOp::Eq,
        value: Some(value),
    }
}

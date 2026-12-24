use super::*;

// Persisted raw routes must never silently lose a newer protection requirement.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct OperatorRouteEntry {
    pub(super) prefix: String,
    pub(super) upstream: SocketAddr,
    pub(super) path: String,
    pub(super) loopback_only: bool,
}

/// Transactional store for operator-mapped routes.
///
/// Lock order is strictly `mutation_lock` -> `committed`:
/// - All mutations (`attach_state_dir`, `put_route`, `remove_route`) acquire
///   `mutation_lock` so disk persistence and in-memory commit execute in a strict
///   total order and failed saves never leak into `committed`.
/// - Read-only coordinator passes (`reconcile_routes`, `build_operator_route_offers`)
///   only briefly acquire `committed` and never block on filesystem I/O.
pub(super) struct OperatorRouteStore {
    mutation_lock: Mutex<Option<Arc<StateDir>>>,
    committed: Mutex<BTreeMap<String, OperatorRouteEntry>>,
}

impl OperatorRouteStore {
    pub(super) fn new() -> Self {
        Self {
            mutation_lock: Mutex::new(None),
            committed: Mutex::new(BTreeMap::new()),
        }
    }

    pub(super) fn snapshot_entries(&self) -> Vec<OperatorRouteEntry> {
        self.committed
            .lock()
            .expect("operator routes lock")
            .values()
            .cloned()
            .collect()
    }
}

impl HttpsPondHandle {
    /// Attaches a durable [`StateDir`], loading any previously persisted operator
    /// routes (`routes.json`) so `koi map` routes and explicit unmaps survive restarts.
    pub fn attach_state_dir(&self, dir: Arc<StateDir>) -> Result<(), PersistError> {
        let mut state_dir_guard = self
            .operator_routes
            .mutation_lock
            .lock()
            .expect("operator routes mutation lock");
        if let Some((_, entries)) =
            dir.read_versioned::<Vec<OperatorRouteEntry>>(ROUTES_FILE, ROUTES_SCHEMA)?
        {
            let mut committed = self
                .operator_routes
                .committed
                .lock()
                .expect("operator routes lock");
            for entry in entries {
                let clean = sanitize_dns_label(&entry.prefix);
                if !clean.is_empty() && clean != "koi" {
                    committed.insert(
                        clean.clone(),
                        OperatorRouteEntry {
                            prefix: clean,
                            ..entry
                        },
                    );
                }
            }
        }
        *state_dir_guard = Some(dir);
        drop(state_dir_guard);
        self.poke();
        Ok(())
    }

    /// Maps a local app at `spec.upstream` under `{prefix}.<machine>.<suffix>`.
    ///
    /// Transactional: when a durable [`StateDir`] is attached, `routes.json` must be
    /// atomically written before authoritative in-memory state or reconciliation changes.
    pub fn put_route(&self, spec: IngressRouteSpec) -> Result<IngressRouteRow, RouteError> {
        let prefix = sanitize_dns_label(&spec.prefix);
        if prefix.is_empty() {
            return Err(RouteError::Invalid(
                "route prefix must be a valid DNS label (e.g. `grafana`)".to_owned(),
            ));
        }
        if prefix == "koi" {
            return Err(RouteError::Invalid(
                "prefix `koi` is reserved for Koi's own UI route".to_owned(),
            ));
        }
        let upstream = parse_local_upstream(&spec.upstream).map_err(RouteError::Invalid)?;
        let path = normalize_display_path(&spec.path);
        let entry = OperatorRouteEntry {
            prefix: prefix.clone(),
            upstream,
            path: path.clone(),
            loopback_only: spec.loopback_only,
        };

        {
            let state_dir_guard = self
                .operator_routes
                .mutation_lock
                .lock()
                .expect("operator routes mutation lock");
            let mut candidate = self
                .operator_routes
                .committed
                .lock()
                .expect("operator routes lock")
                .clone();
            candidate.insert(prefix.clone(), entry);
            if let Some(dir) = state_dir_guard.as_ref() {
                let entries: Vec<OperatorRouteEntry> = candidate.values().cloned().collect();
                dir.write_versioned(ROUTES_FILE, ROUTES_SCHEMA, &entries)?;
            }
            *self
                .operator_routes
                .committed
                .lock()
                .expect("operator routes lock") = candidate;
        }
        self.poke();

        let snap = self.info();
        let (fqdn, url) = match (snap.machine_name.as_deref(), snap.suffix.as_deref()) {
            (Some(machine), Some(suffix)) => {
                let label = sanitize_dns_label(machine);
                let fqdn = format!("{prefix}.{label}.{suffix}");
                let port = snap
                    .listen_addr
                    .as_deref()
                    .and_then(|s| s.parse::<SocketAddr>().ok())
                    .map(|a| a.port())
                    .unwrap_or(443);
                let url = format_https_url(&fqdn, port, &path);
                (fqdn, url)
            }
            _ => (
                prefix.clone(),
                format!("https://{prefix}.<machine>.<suffix>{path}"),
            ),
        };

        let stable_id = format!("route:{prefix}");
        let service_id = service_id_for(OPERATOR_ROUTE_OWNER, &stable_id);
        let endpoint_id = endpoint_id_for(
            OPERATOR_ROUTE_OWNER,
            &stable_id,
            &upstream.ip().to_string(),
            upstream.port(),
        );

        Ok(IngressRouteRow {
            prefix,
            fqdn,
            url,
            upstream: upstream.to_string(),
            source: "operator".to_owned(),
            loopback_only: spec.loopback_only,
            service_id: Some(service_id),
            endpoint_id: Some(endpoint_id),
        })
    }

    /// Removes an operator-mapped `{prefix}` route.
    ///
    /// Transactional: when a durable [`StateDir`] is attached, `routes.json` must be
    /// atomically written before the route is removed from authoritative in-memory state.
    pub fn remove_route(&self, prefix: &str) -> Result<bool, RouteError> {
        let clean = sanitize_dns_label(prefix);
        if clean == "koi" {
            return Err(RouteError::Invalid(
                "built-in route `koi` cannot be removed".to_owned(),
            ));
        }

        let removed = {
            let state_dir_guard = self
                .operator_routes
                .mutation_lock
                .lock()
                .expect("operator routes mutation lock");
            let mut candidate = self
                .operator_routes
                .committed
                .lock()
                .expect("operator routes lock")
                .clone();
            if candidate.remove(&clean).is_none() {
                false
            } else {
                if let Some(dir) = state_dir_guard.as_ref() {
                    let entries: Vec<OperatorRouteEntry> = candidate.values().cloned().collect();
                    dir.write_versioned(ROUTES_FILE, ROUTES_SCHEMA, &entries)?;
                }
                *self
                    .operator_routes
                    .committed
                    .lock()
                    .expect("operator routes lock") = candidate;
                true
            }
        };
        if removed {
            self.poke();
        }
        Ok(removed)
    }

    /// Returns a snapshot of committed operator-mapped route prefixes and upstreams.
    pub fn operator_route_entries(&self) -> Vec<(String, String, String, bool)> {
        self.operator_routes
            .snapshot_entries()
            .into_iter()
            .map(|e| (e.prefix, e.upstream.to_string(), e.path, e.loopback_only))
            .collect()
    }
}
fn parse_local_upstream(raw: &str) -> Result<SocketAddr, String> {
    let trimmed = raw.trim();
    if let Ok(port) = trimmed.parse::<u16>() {
        if port == 0 {
            return Err("upstream port must be greater than 0".to_owned());
        }
        return Ok(SocketAddr::from(([127, 0, 0, 1], port)));
    }
    trimmed.parse::<SocketAddr>().map_err(|e| {
        format!("invalid upstream `{trimmed}` (expected port like `3000` or `127.0.0.1:3000`): {e}")
    })
}

fn normalize_display_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "/" {
        String::new()
    } else if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!("/{trimmed}")
    }
}

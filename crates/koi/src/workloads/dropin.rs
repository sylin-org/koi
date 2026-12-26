//! Declarative static drop-in route/offer loader (`<data_dir>/routes.d/*.{json,conf,toml}`).
//!
//! Boundary law: projects strictly into `kernel`'s universal Offer/Coverage
//! contract; never imports `network`, `certmesh`, or `surfaces`.

use crate::kernel::Kernel;
use crate::kernel::grant::CallerContext;
use futures_util::StreamExt;
use koi_wire::{
    Coverage, ExposurePolicy, Lifetime, Locality, OfferSpec, OwnerCoverageUpdate, ReadinessMode,
    ReplaceOffersRequest, sanitize_dns_label,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::JoinHandle;

pub const DROPIN_OWNER: &str = "dropin";
const MAX_DROPIN_FILE_BYTES: u64 = 64 * 1024;
const MAX_DROPIN_FILES: usize = 128;
const RETRY_ATTACH: Duration = Duration::from_secs(15);

/// Declarative service offer loaded from a file under `<data_dir>/routes.d/`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DropInRouteSpec {
    pub name: String,
    pub port: u16,
    #[serde(default = "default_address")]
    pub address: String,
    #[serde(default = "default_kind")]
    pub kind: String,
    #[serde(default = "default_scheme")]
    pub scheme: String,
    #[serde(default)]
    pub exposure: DropInExposure,
    #[serde(default)]
    pub readiness_path: String,
    #[serde(default)]
    pub project: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DropInExposure {
    #[default]
    Lan,
    LocalOnly,
}

fn default_address() -> String {
    "127.0.0.1".to_owned()
}

fn default_kind() -> String {
    "_http._tcp".to_owned()
}

fn default_scheme() -> String {
    "http".to_owned()
}

/// Parses either a JSON object/array or a flat `key = value` `.conf`/`.toml` drop-in file.
pub fn parse_dropin_file(path: &Path, raw: &str) -> Result<Vec<DropInRouteSpec>, String> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ext == "json" {
        let trimmed = raw.trim();
        if trimmed.starts_with('[') {
            serde_json::from_str::<Vec<DropInRouteSpec>>(trimmed).map_err(|e| e.to_string())
        } else {
            serde_json::from_str::<DropInRouteSpec>(trimmed)
                .map(|s| vec![s])
                .map_err(|e| e.to_string())
        }
    } else if matches!(ext.as_str(), "conf" | "toml") {
        parse_flat_kv_specs(raw)
    } else {
        Ok(Vec::new())
    }
}

fn parse_flat_kv_specs(raw: &str) -> Result<Vec<DropInRouteSpec>, String> {
    let mut sections: Vec<BTreeMap<String, String>> = Vec::new();
    let mut current: BTreeMap<String, String> = BTreeMap::new();

    for (idx, raw_line) in raw.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if !current.is_empty() {
                sections.push(std::mem::take(&mut current));
            }
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(format!("line {}: expected `key = value`", idx + 1));
        };
        let key = k.trim().to_ascii_lowercase();
        let val = unquote_value(v.trim());
        current.insert(key, val);
    }
    if !current.is_empty() {
        sections.push(current);
    }

    let mut out = Vec::with_capacity(sections.len());
    for map in sections {
        let name = map
            .get("name")
            .or_else(|| map.get("prefix"))
            .cloned()
            .ok_or_else(|| "drop-in missing required `name`".to_owned())?;
        let port_raw = map
            .get("port")
            .ok_or_else(|| format!("drop-in `{name}` missing required `port`"))?;
        let port: u16 = port_raw
            .parse()
            .map_err(|_| format!("drop-in `{name}` has invalid port `{port_raw}`"))?;
        let exposure = match map
            .get("exposure")
            .map(|s| s.to_ascii_lowercase())
            .as_deref()
        {
            Some("local_only" | "local" | "loopback") => DropInExposure::LocalOnly,
            _ => DropInExposure::Lan,
        };
        out.push(DropInRouteSpec {
            name,
            port,
            address: map.get("address").cloned().unwrap_or_else(default_address),
            kind: map.get("kind").cloned().unwrap_or_else(default_kind),
            scheme: map.get("scheme").cloned().unwrap_or_else(default_scheme),
            exposure,
            readiness_path: map.get("readiness_path").cloned().unwrap_or_default(),
            project: map.get("project").cloned().unwrap_or_default(),
        });
    }
    Ok(out)
}

fn unquote_value(v: &str) -> String {
    let trimmed = v.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        return trimmed[1..trimmed.len() - 1].to_owned();
    }
    // Strip trailing inline comment on unquoted values.
    trimmed
        .split_once(" #")
        .map(|(head, _)| head.trim())
        .unwrap_or(trimmed)
        .to_owned()
}

/// Scans `dir` (non-recursively, rejecting symlinks and oversized files) and converts
/// all valid drop-in route specs into kernel [`OfferSpec`] entries.
pub fn load_dropin_offers(dir: &Path, host_name: &str) -> Vec<OfferSpec> {
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return Vec::new();
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Vec::new();
    }

    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .collect();
    paths.sort();

    let mut offers = Vec::new();
    for path in paths.into_iter().take(MAX_DROPIN_FILES) {
        let Ok(fmeta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if fmeta.file_type().is_symlink() || !fmeta.is_file() || fmeta.len() > MAX_DROPIN_FILE_BYTES
        {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let specs = match parse_dropin_file(&path, &raw) {
            Ok(specs) => specs,
            Err(err) => {
                tracing::warn!(path = %path.display(), error = %err, "ignoring invalid drop-in route file");
                continue;
            }
        };
        let stem = path.file_name().and_then(|n| n.to_str()).unwrap_or("route");
        for spec in specs {
            if let Some(offer) = spec_to_offer(&spec, stem, host_name) {
                offers.push(offer);
            }
        }
    }
    offers
}

fn spec_to_offer(spec: &DropInRouteSpec, file_stem: &str, host_name: &str) -> Option<OfferSpec> {
    let label = sanitize_dns_label(&spec.name);
    if label.is_empty() || spec.port == 0 {
        return None;
    }
    let ip: IpAddr = spec.address.trim().parse().ok()?;
    let exposure = match spec.exposure {
        DropInExposure::Lan => ExposurePolicy::LanDiscoverable,
        DropInExposure::LocalOnly => ExposurePolicy::LocalOnly,
    };
    let locality = if ip.is_loopback() {
        Locality::Loopback
    } else {
        Locality::Lan
    };
    let readiness = if spec.readiness_path.trim().is_empty() {
        ReadinessMode::Declared
    } else {
        ReadinessMode::Http {
            path: spec.readiness_path.trim().to_owned(),
        }
    };
    let stable_id = format!("dropin:{file_stem}:{label}");
    Some(OfferSpec {
        stable_id,
        generation: format!("{ip}:{}", spec.port),
        service_name: label,
        kind: spec.kind.trim().to_owned(),
        host: host_name.to_owned(),
        address: ip.to_string(),
        port: spec.port,
        locality,
        network_scope: "lan".to_owned(),
        scheme: spec.scheme.trim().to_ascii_lowercase(),
        exposure,
        lifetime: Lifetime::Session,
        lease_ttl_ms: None,
        project: spec.project.trim().to_owned(),
        readiness,
        origin: DROPIN_OWNER.to_owned(),
    })
}

fn attach(dir: &Path) -> Result<linqr_fs::FsSignals, String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    if !fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir()) {
        return Err("expected a real drop-in directory".into());
    }
    linqr_fs::fs.files(dir).signals().map_err(|e| e.to_string())
}

/// Handle to a running background `<data_dir>/routes.d` reconciler.
pub struct DropInWatcherHandle {
    shutdown: Option<watch::Sender<bool>>,
    task: JoinHandle<()>,
}

impl DropInWatcherHandle {
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(true);
        }
        let _ = self.task.await;
    }
}

/// Spawns an idempotent background watcher for `dir` (`<data_dir>/routes.d`).
pub fn spawn_dropin_watcher(
    dir: PathBuf,
    host_name: String,
    kernel: Arc<Kernel>,
) -> DropInWatcherHandle {
    let (tx, mut rx) = watch::channel(false);
    let task = tokio::spawn(async move {
        let mut signals = None;
        loop {
            // Attach before the snapshot so a concurrent rename queues a rescan.
            if signals.is_none() {
                match attach(&dir) {
                    Ok(stream) => signals = Some(stream),
                    Err(error) => {
                        tracing::warn!(%error,"drop-in watcher unavailable, retrying in 15 seconds")
                    }
                }
            }
            let offers = load_dropin_offers(&dir, &host_name);
            let _ = kernel.replace_offers(
                &CallerContext::local_operator(),
                ReplaceOffersRequest {
                    owner: DROPIN_OWNER.to_owned(),
                    offers,
                },
            );
            let _ = kernel.set_owner_coverage(
                &CallerContext::local_operator(),
                OwnerCoverageUpdate {
                    owner: DROPIN_OWNER.to_owned(),
                    coverage: Coverage::Available,
                },
            );
            tokio::select! {
                biased;
                _ = rx.wait_for(|v|*v) => break,
                _ = async {
                    if let Some(stream)=signals.as_mut(){
                        if stream.next().await.is_none(){signals=None;}
                        else {
                            // LinqR coalesces pending notifications into one slot.
                            tokio::time::sleep(Duration::from_millis(15)).await;
                            if !dir.is_dir(){signals=None;}
                        }
                    }else{tokio::time::sleep(RETRY_ATTACH).await;}
                } => {}
            }
        }
    });
    DropInWatcherHandle {
        shutdown: Some(tx),
        task,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn dropin_rename_and_removal_refresh_the_snapshot() {
        let tmp = tempfile::tempdir().expect("temp");
        let dir = tmp.path().join("routes.d");
        fs::create_dir(&dir).expect("dir");
        let path = dir.join("app.json");
        fs::write(&path, r#"{"name":"first","port":9000}"#).expect("initial");
        let kernel = Kernel::new();
        let watcher = spawn_dropin_watcher(dir, "test".into(), kernel.clone());
        async fn wait(kernel: &Kernel, expected: Option<u16>) {
            tokio::time::timeout(Duration::from_secs(2), async {
                while kernel
                    .store()
                    .offers
                    .snapshot()
                    .rows
                    .first()
                    .map(|r| r.port)
                    != expected
                {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("change signal");
        }
        wait(&kernel, Some(9000)).await;
        let mut staged = tempfile::NamedTempFile::new_in(tmp.path()).expect("temp");
        std::io::Write::write_all(&mut staged, br#"{"name":"other","port":9001}"#).expect("write");
        staged.persist(&path).expect("rename");
        wait(&kernel, Some(9001)).await;
        fs::remove_file(path).expect("remove");
        wait(&kernel, None).await;
        watcher.shutdown().await;
    }

    #[test]
    fn parses_json_and_conf_dropin_files_and_skips_invalid() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("01-grafana.conf"),
            "# Grafana dashboard\nname = \"grafana\"\nport = 3000\naddress = \"127.0.0.1\"\nexposure = \"lan\"\nreadiness_path = \"/api/health\"\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("02-api.json"),
            r#"{"name":"internal-api","port":8080,"exposure":"local_only","scheme":"h2"}"#,
        )
        .unwrap();
        fs::write(dir.path().join("99-broken.conf"), "not-a-valid-line").unwrap();

        let offers = load_dropin_offers(dir.path(), "box-1");
        assert_eq!(offers.len(), 2);
        assert_eq!(offers[0].service_name, "grafana");
        assert_eq!(offers[0].port, 3000);
        assert_eq!(offers[0].exposure, ExposurePolicy::LanDiscoverable);
        assert_eq!(
            offers[0].readiness,
            ReadinessMode::Http {
                path: "/api/health".to_owned()
            }
        );
        assert_eq!(offers[1].service_name, "internal-api");
        assert_eq!(offers[1].exposure, ExposurePolicy::LocalOnly);
        assert_eq!(offers[1].scheme, "h2");
    }
}

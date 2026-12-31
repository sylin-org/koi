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
/// all valid entries for preview. Use [`try_load_dropin_offers`] for a complete scan of [`OfferSpec`] entries.
pub fn load_dropin_offers(dir: &Path, host_name: &str) -> Vec<OfferSpec> {
    // Compatibility preview only. Never use this lossy helper to replace inventory.
    scan_dropins(dir, host_name)
        .map(|scan| scan.offers)
        .unwrap_or_default()
}

/// Strict one-shot inventory. Callers replacing a live inventory must distinguish
/// a failed or partial scan from a successfully observed empty directory.
pub fn try_load_dropin_offers(dir: &Path, host_name: &str) -> std::io::Result<Vec<OfferSpec>> {
    let scan = scan_dropins(dir, host_name)?;
    if scan.rejected != 0 {
        return Err(std::io::Error::other(format!(
            "{} invalid drop-ins",
            scan.rejected
        )));
    }
    Ok(scan.offers)
}

#[derive(Default)]
struct Inventory {
    offers: Vec<OfferSpec>,
    rejected: usize,
}

fn scan_dropins(dir: &Path, host_name: &str) -> std::io::Result<Inventory> {
    use std::io::Read;
    if !fs::symlink_metadata(dir)?.is_dir() {
        return Err(std::io::Error::other("expected a drop-in directory"));
    }
    let mut paths = Vec::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if !path
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|s| matches!(s.to_ascii_lowercase().as_str(), "json" | "conf" | "toml"))
        {
            continue;
        }
        if paths.len() == MAX_DROPIN_FILES {
            return Err(std::io::Error::other("drop-in file limit exceeded"));
        }
        paths.push(path);
    }
    paths.sort();
    let mut inventory = Inventory::default();
    for path in paths {
        let mut raw = String::new();
        let read = || -> std::io::Result<String> {
            let meta = fs::symlink_metadata(&path)?;
            if !meta.is_file() || meta.len() > MAX_DROPIN_FILE_BYTES {
                return Err(std::io::Error::other("expected a bounded regular file"));
            }
            fs::File::open(&path)?
                .take(MAX_DROPIN_FILE_BYTES + 1)
                .read_to_string(&mut raw)?;
            if raw.len() as u64 > MAX_DROPIN_FILE_BYTES {
                return Err(std::io::Error::other("oversized route file"));
            }
            Ok(raw)
        };
        let raw = match read() {
            Ok(v) => v,
            Err(error) => {
                inventory.rejected += 1;
                tracing::warn!(%error,path=%path.display(),"unreadable drop-in");
                continue;
            }
        };
        let specs = match parse_dropin_file(&path, &raw) {
            Ok(specs) => specs,
            Err(err) => {
                tracing::warn!(path = %path.display(), error = %err, "ignoring invalid drop-in route file");
                inventory.rejected += 1;
                continue;
            }
        };
        let stem = path.file_name().and_then(|n| n.to_str()).unwrap_or("route");
        for spec in specs {
            if let Some(offer) = spec_to_offer(&spec, stem, host_name) {
                inventory.offers.push(offer);
            } else {
                inventory.rejected += 1;
            }
        }
    }
    Ok(inventory)
}

fn publish_inventory(
    kernel: &Kernel,
    result: std::io::Result<Inventory>,
) -> Result<u64, crate::kernel::KernelError> {
    let (offers, coverage) = match result {
        Ok(Inventory {
            offers,
            rejected: 0,
        }) => (offers, Coverage::Available),
        Ok(Inventory { offers, rejected }) => (
            offers,
            Coverage::Unavailable {
                reason: format!("{rejected} invalid or unreadable route files or entries"),
            },
        ),
        Err(error) => (
            Vec::new(),
            Coverage::Unavailable {
                reason: format!("Drop-in scan failed: {}", error.kind()),
            },
        ),
    };
    let caller = CallerContext::local_operator();
    let request = ReplaceOffersRequest {
        owner: DROPIN_OWNER.into(),
        offers,
    };
    let publication = kernel.replace_observation(&caller, request, coverage);
    if let Err(error) = &publication
        && let Err(err) = kernel.set_owner_coverage(
            &caller,
            OwnerCoverageUpdate {
                owner: DROPIN_OWNER.into(),
                coverage: Coverage::Unavailable {
                    reason: error.to_string(),
                },
            },
        )
    {
        tracing::warn!(%err,"drop-in coverage update rejected");
    }
    publication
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
            let path = dir.clone();
            let host = host_name.clone();
            let scan = tokio::task::spawn_blocking(move || scan_dropins(&path, &host))
                .await
                .map_err(std::io::Error::other)
                .and_then(|v| v);
            let mut retry = scan.as_ref().map_or(true, |s| s.rejected != 0);
            if let Err(error) = publish_inventory(&kernel, scan) {
                retry = true;
                tracing::warn!(%error,"drop-in publication rejected");
            }
            tokio::select! {
                            biased;
                            _ = rx.wait_for(|v|*v) => break,
            _ = tokio::time::sleep(RETRY_ATTACH), if retry => {},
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

#[test]
fn incomplete_observation_never_looks_like_confirmed_withdrawal() {
    let kernel = Kernel::new();
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("app.json");
    let read = || {
        publish_inventory(&kernel, scan_dropins(dir.path(), "host")).unwrap();
        kernel.store().offers.snapshot()
    };
    let good = r#"{"name":"app","port":8080}"#;
    fs::write(&file, good).unwrap();
    let initial = read();
    assert_eq!(initial.rows.len(), 1);
    fs::write(&file, "{").unwrap();
    let failed = read();
    assert!(failed.rows.is_empty());
    assert_ne!(failed.coverage, Coverage::Available);
    let revision = kernel.status().revision;
    read();
    assert_eq!(kernel.status().revision, revision);
    fs::write(&file, good).unwrap();
    assert_eq!(read().coverage, Coverage::Available);
    fs::remove_file(file).unwrap();
    let removed = read();
    assert!(removed.rows.is_empty());
    assert_eq!(removed.coverage, Coverage::Available);
    publish_inventory(&kernel, Err(std::io::ErrorKind::PermissionDenied.into())).unwrap();
    assert_ne!(
        kernel.store().offers.snapshot().coverage,
        Coverage::Available
    );
}

#[test]
fn rejected_publication_marks_previous_snapshot_unavailable_then_recovers() {
    let kernel = Kernel::new();
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("app.json"), r#"{"name":"app","port":8080}"#).unwrap();
    let scan = || scan_dropins(dir.path(), "host");
    publish_inventory(&kernel, scan()).unwrap();
    let mut inventory = scan().unwrap();
    let offer = inventory.offers[0].clone();
    for i in 0..=crate::kernel::intent::MAX_OFFERS_PER_OWNER {
        let mut entry = offer.clone();
        entry.stable_id = format!("app-{i}");
        inventory.offers.push(entry);
    }
    assert!(matches!(
        publish_inventory(&kernel, Ok(inventory)),
        Err(crate::kernel::KernelError::Capacity(_))
    ));
    let failed = kernel.store().offers.snapshot();
    assert_ne!(failed.coverage, Coverage::Available);
    assert_eq!(failed.rows.len(), 1);
    publish_inventory(&kernel, scan()).unwrap();
    assert_eq!(
        kernel.store().offers.snapshot().coverage,
        Coverage::Available
    );
}

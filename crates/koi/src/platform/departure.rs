//! Durable ownership for machine integration. The staged public CA doubles
//! as a receipt for installations predating the DNS marker.
use super::{DnsSuffix, ca_bundle, common, current_adapter};
use std::{fs, io, path::Path};

const DNS: &str = "managed-dns";

fn retire_anchor(
    adapter: &dyn super::PlatformAdapter,
    path: &Path,
    suffix: &DnsSuffix,
) -> io::Result<()> {
    common::check_anchor(path, None).map_err(io::Error::other)?;
    let pem = fs::read_to_string(path)?;
    adapter
        .retire_anchor(suffix, path)
        .map_err(io::Error::other)?;
    if ca_bundle::installed(&pem) {
        return Err(io::Error::other(
            "Retired Web Root remains active. Check independently configured trust sources",
        ));
    }
    Ok(())
}

fn receipts(dir: &Path) -> io::Result<(Option<DnsSuffix>, std::collections::BTreeSet<String>)> {
    let marker = dir.join(DNS);
    let previous = match fs::read_to_string(&marker) {
        Ok(name) => Some(DnsSuffix::new(&name).map_err(io::Error::other)?),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    let mut retired = std::collections::BTreeSet::new();
    if let Some(name) = &previous {
        retired.insert(name.to_string());
    }
    for item in fs::read_dir(dir)? {
        let entry = item?;
        let file = entry.file_name();
        if let Some(name) = file
            .to_str()
            .and_then(|f| f.strip_prefix("koi-web-root-"))
            .and_then(|f| f.strip_suffix(".crt"))
        {
            let suffix = DnsSuffix::new(name).map_err(io::Error::other)?;
            if &*suffix == name {
                retired.insert(name.to_owned());
            }
        }
    }
    Ok((previous, retired))
}

/// A boot can inherit a previous process's live block, even if no roster
/// or network is available yet. Never derive an owner from file contents.
pub(crate) fn recover(
    dir: &Path,
    mut cleanup: impl FnMut(&DnsSuffix) -> Result<(), super::SystemTrustError>,
) -> io::Result<()> {
    if dir.as_os_str().is_empty() || !dir.try_exists()? {
        return Ok(());
    }
    let mut failure = None;
    for name in receipts(dir)?.1 {
        let suffix = DnsSuffix::new(&name).map_err(io::Error::other)?;
        if let Err(err) = cleanup(&suffix) {
            failure = Some(io::Error::other(err));
        }
    }
    failure.map_or(Ok(()), Err)
}

/// Called only by the serialized, elevated trust writer on membership changes.
/// Leave receipts in place on failure so restart and bounded retries converge.
pub(crate) fn reconcile(dir: &Path, active: Option<&str>) -> io::Result<()> {
    reconcile_with(current_adapter(), dir, active, true)
}

pub(crate) fn reconcile_with(
    adapter: &dyn super::PlatformAdapter,
    dir: &Path,
    active: Option<&str>,
    hosts: bool,
) -> io::Result<()> {
    reconcile_using(
        dir,
        active,
        |suffix| {
            if hosts {
                adapter.remove_split_dns_impl(suffix)
            } else {
                adapter.remove_native_dns(suffix)
            }
        },
        |path, suffix| retire_anchor(adapter, path, suffix),
    )
}

fn reconcile_using(
    dir: &Path,
    active: Option<&str>,
    mut remove: impl FnMut(&DnsSuffix) -> Result<(), super::SystemTrustError>,
    mut retire: impl FnMut(&Path, &DnsSuffix) -> io::Result<()>,
) -> io::Result<()> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    if let Some(name) = active {
        DnsSuffix::new(name).map_err(io::Error::other)?;
        fs::create_dir_all(dir)?;
    } else if !dir.try_exists()? {
        return Ok(());
    }
    let marker = dir.join(DNS);
    let (previous, retired) = receipts(dir)?;
    for name in retired {
        if active == Some(name.as_str()) {
            continue;
        }
        let suffix = DnsSuffix::new(&name).map_err(io::Error::other)?;
        let path = dir.join(format!("koi-web-root-{name}.crt"));
        let dns = remove(&suffix);
        if path.try_exists()? {
            retire(&path, &suffix)?;
            dns.map_err(io::Error::other)?;
            fs::remove_file(path)?;
        } else {
            dns.map_err(io::Error::other)?;
        }
        if previous.as_deref() == Some(&name) {
            fs::remove_file(&marker)?;
        }
    }
    if let Some(name) = active
        && previous.as_deref() != Some(name)
    {
        crate::kernel::persist::atomic_write_bytes(&marker, name.as_bytes())
            .map_err(io::Error::other)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_machine_removal_discovers_both_receipts_and_retries_failures() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let base = dir.path();
        let marker = base.join(DNS);
        let hosts = base.join("hosts");
        let original = "127.0.0.1 localhost\n# administrator\n";
        fs::write(&hosts, original)?;
        fs::write(&marker, "internal")?;
        for suffix in ["internal", "old.internal"] {
            fs::write(base.join(format!("koi-web-root-{suffix}.crt")), suffix)?;
            common::sync_hosts_at(
                &hosts,
                suffix,
                &[(format!("peer.{suffix}"), "192.0.2.1".parse().expect("IP"))],
            )?;
        }
        assert!(
            reconcile_using(
                base,
                None,
                |_| Err(super::super::SystemTrustError::Unsupported("busy".into())),
                |_, _| Ok(())
            )
            .is_err()
        );
        assert!(marker.exists());
        let mut removed = Vec::new();
        let mut retired = Vec::new();
        reconcile_using(
            base,
            None,
            |suffix| {
                removed.push(suffix.to_string());
                common::sync_hosts_at(&hosts, suffix, &[])?;
                Ok(())
            },
            |path, suffix| {
                assert_eq!(fs::read_to_string(path)?, suffix.to_string());
                retired.push(suffix.to_string());
                Ok(())
            },
        )?;
        assert_eq!(removed, ["internal", "old.internal"]);
        assert_eq!(removed, retired);
        assert_eq!(fs::read_to_string(hosts)?, original);
        assert!(receipts(base)?.1.is_empty());
        Ok(())
    }
}

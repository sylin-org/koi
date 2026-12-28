//! Durable ownership for machine integration. The staged public CA doubles
//! as a receipt for installations predating the DNS marker.
use super::{DnsSuffix, ca_bundle, common, current_adapter};
use std::{fs, io, path::Path};

const DNS: &str = "managed-dns";

fn retire_anchor(path: &Path, suffix: &DnsSuffix) -> io::Result<()> {
    common::check_anchor(path, None).map_err(io::Error::other)?;
    let pem = fs::read_to_string(path)?;
    current_adapter()
        .retire_anchor(suffix, path)
        .map_err(io::Error::other)?;
    if ca_bundle::installed(&pem) {
        return Err(io::Error::other(
            "Retired Web Root remains active. Check independently configured trust sources",
        ));
    }
    Ok(())
}

/// Called only by the serialized, elevated trust writer on membership changes.
/// Leave receipts in place on failure so restart and bounded retries converge.
pub(crate) fn reconcile(dir: &Path, active: Option<&str>) -> io::Result<()> {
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
    for name in retired {
        if active == Some(name.as_str()) {
            continue;
        }
        let suffix = DnsSuffix::new(&name).map_err(io::Error::other)?;
        let path = dir.join(format!("koi-web-root-{name}.crt"));
        let dns = current_adapter().remove_split_dns_impl(&suffix);
        if path.try_exists()? {
            retire_anchor(&path, &suffix)?;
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

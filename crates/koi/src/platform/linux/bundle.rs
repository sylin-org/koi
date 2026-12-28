//! The generation owns the baseline. The activation hook and membership
//! worker serialize changes to one public, boot-scoped bundle. The managed
//! tail is its own receipt, so a crash cannot separate ownership from trust.
use super::*;
use crate::platform::DnsSuffix;
use std::io::{self, Write};

const DIRECTORY: &str = "/run/koi-trust/certs";
const SYSTEM: &str = "/etc/ssl/certs/ca-certificates.crt";
const BUNDLE: &str = "ca-certificates.crt";
const MARKER: &[u8] = b"\n# Koi managed Web Root: ";

enum Change<'a> {
    Activate,
    Install(&'a DnsSuffix, &'a Path),
    Remove(&'a DnsSuffix, Option<&'a str>),
}

fn unsupported(msg: &str) -> SystemTrustError {
    SystemTrustError::Unsupported(msg.into())
}

fn tail(bytes: &[u8]) -> Result<Option<(DnsSuffix, &str)>, SystemTrustError> {
    let Some(start) = bytes.windows(MARKER.len()).position(|w| w == MARKER) else {
        return Ok(None);
    };
    let (label, pem) = std::str::from_utf8(&bytes[start + MARKER.len()..])
        .ok()
        .and_then(|s| s.split_once('\n'))
        .ok_or(SystemTrustError::InvalidPem)?;
    if !crate::web_pki::managed_root(pem) {
        return Err(SystemTrustError::InvalidPem);
    }
    Ok(Some((DnsSuffix::new(label)?, pem)))
}

#[cfg(unix)]
fn protected(path: &Path, directory: bool) -> Result<(), SystemTrustError> {
    use std::os::unix::fs::MetadataExt;
    let m = path.symlink_metadata()?;
    if !(if directory { m.is_dir() } else { m.is_file() }) || m.uid() != 0 || m.mode() & 0o022 != 0
    {
        return Err(unsupported(
            "Expected a protected root-owned Koi trust path",
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn protected(_: &Path, _: bool) -> Result<(), SystemTrustError> {
    Err(unsupported("Requires a Linux system profile"))
}

pub(crate) fn activate() -> Result<(), SystemTrustError> {
    update(Change::Activate)
}

pub(super) fn install(suffix: &DnsSuffix, path: &Path) -> Result<(), SystemTrustError> {
    update(Change::Install(suffix, path))
}

pub(super) fn remove(suffix: &DnsSuffix) -> Result<(), SystemTrustError> {
    update(Change::Remove(suffix, None))
}

pub(crate) fn remove_matching(suffix: &DnsSuffix, pem: &str) -> Result<(), SystemTrustError> {
    update(Change::Remove(suffix, Some(pem)))
}

fn update(change: Change<'_>) -> Result<(), SystemTrustError> {
    let source = match crate::platform::current_adapter().id() {
        "linux-nixos" => "/etc/koi-trust-base.crt",
        "linux-guix" => "/run/current-system/profile/etc/ssl/certs/ca-certificates.crt",
        // Guix can activate the system profile before installing /etc/os-release.
        _ if matches!(change, Change::Activate)
            && Path::new("/run/current-system/profile")
                .canonicalize()
                .is_ok_and(|p| p.starts_with("/gnu/store")) =>
        {
            "/run/current-system/profile/etc/ssl/certs/ca-certificates.crt"
        }
        _ => return Err(unsupported("Requires a Koi NixOS or Guix activation")),
    };
    if !is_process_elevated() {
        return Err(SystemTrustError::ElevationRequired(
            "machine trust requires root".into(),
        ));
    }
    let dir = Path::new(DIRECTORY);
    for parent in [Path::new("/run/koi-trust"), dir] {
        if matches!(change, Change::Activate) && !parent.try_exists()? {
            fs::create_dir(parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(parent, fs::Permissions::from_mode(0o755))?;
            }
        }
        protected(parent, true)?;
    }
    let lock = fs::File::open(dir)?;
    lock.lock()?;
    let live = dir.join(BUNDLE);
    if !matches!(change, Change::Activate) && Path::new(SYSTEM).canonicalize()? != live {
        return Err(unsupported(
            "Activate the Koi system module before managing trust",
        ));
    }
    let original = match fs::symlink_metadata(&live) {
        Ok(_) => {
            protected(&live, false)?;
            fs::read(&live)?
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e.into()),
    };
    let mut root = tail(&original)?;
    let incoming;
    match change {
        Change::Activate => (),
        Change::Install(suffix, path) => {
            incoming = fs::read_to_string(path)?;
            if !crate::web_pki::managed_root(&incoming) || !crate::web_pki::root_valid(&incoming) {
                return Err(SystemTrustError::InvalidPem);
            }
            if let Some((old, pem)) = &root
                && (**old != **suffix
                    || crate::web_pki::certificate(pem) != crate::web_pki::certificate(&incoming))
            {
                return Err(unsupported(
                    "Managed root changed. Verify the space before koi trust install --replace",
                ));
            }
            root = Some((suffix.clone(), &incoming));
        }
        Change::Remove(suffix, expected) => {
            if let Some((name, pem)) = &root
                && name == suffix
            {
                if expected.is_some_and(|expected| {
                    crate::web_pki::certificate(expected) != crate::web_pki::certificate(pem)
                }) {
                    return Err(unsupported("Refusing to retire a different managed root"));
                }
                root = None;
            }
        }
    }
    let base = Path::new(source).canonicalize()?;
    if !base.starts_with("/nix/store") && !base.starts_with("/gnu/store") {
        return Err(unsupported(
            "The baseline must come from the active system store",
        ));
    }
    let mut bytes = fs::read(base)?;
    if !bytes
        .windows(b"-----BEGIN CERTIFICATE-----".len())
        .any(|w| w == b"-----BEGIN CERTIFICATE-----")
        || tail(&bytes)?.is_some()
    {
        return Err(unsupported("Invalid system trust baseline"));
    }
    if let Some((name, pem)) = root
        && !active_trust(&bytes, pem.as_bytes())
    {
        bytes.extend_from_slice(MARKER);
        bytes.extend_from_slice(name.as_bytes());
        bytes.push(b'\n');
        bytes.extend_from_slice(pem.as_bytes());
    }
    // Keep Guix hashed anchors and individual CA files available to directory readers.
    #[cfg(target_os = "linux")]
    if matches!(change, Change::Activate) && source.starts_with("/run/") {
        let profile = Path::new(source).parent().expect("profile certs");
        for item in fs::read_dir(profile)? {
            let name = item?.file_name();
            let link = dir.join(&name);
            if name != BUNDLE && !link.is_symlink() {
                std::os::unix::fs::symlink(profile.join(name), link)?;
            }
        }
        for item in fs::read_dir(dir)? {
            let link = item?.path();
            if link.is_symlink()
                && link.read_link()?.parent() == Some(profile)
                && !link.try_exists()?
            {
                fs::remove_file(link)?;
            }
        }
    }
    if bytes != original {
        let mut out = tempfile::NamedTempFile::new_in(dir)?;
        out.write_all(&bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            out.as_file()
                .set_permissions(fs::Permissions::from_mode(0o644))?;
        }
        out.as_file().sync_all()?;
        out.persist(&live).map_err(|e| e.error)?;
    }
    Ok(())
}

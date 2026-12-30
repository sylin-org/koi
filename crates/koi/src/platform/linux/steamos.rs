//! Machine installation on SteamOS. The /opt offload belongs to the OS.
//! Keep paths relative to this product so independent installs never hide /usr.
use std::{fs, io, os::unix::fs::MetadataExt, path::Path};

pub(super) const BIN: &str = "/opt/koi/bin/koi";
const FILES: [(&str, &str); 2] = [
    (
        "/etc/profile.d/sylin-koi.sh",
        "case \":$PATH:\" in *:/opt/koi/bin:*) ;; *) export PATH=\"$PATH:/opt/koi/bin\" ;; esac\n",
    ),
    (
        "/etc/atomic-update.conf.d/sylin-koi.conf",
        "/etc/profile.d/sylin-koi.sh\n/etc/ca-certificates/trust-source/anchors/koi-*.crt\n/etc/systemd/resolved.conf.d/koi-*.conf\n/etc/firewalld/zones/public.xml\n",
    ),
];

fn offloaded(mounts: &str) -> bool {
    // Reject stacked mounts and volatile replacements, even if a hidden
    // lower mount would have passed the permission check.
    let mut entries = mounts.lines().filter_map(|line| {
        let mut fields = line.split_whitespace();
        if fields.nth(4)? != "/opt" {
            return None;
        }
        let options = fields.next()?;
        let (_, filesystem) = line.split_once(" - ")?;
        Some((options, filesystem))
    });
    let Some((options, filesystem)) = entries.next() else {
        return false;
    };
    let mut fs = filesystem.split_whitespace();
    entries.next().is_none()
        && options.split(',').any(|o| o == "rw")
        && !options.split(',').any(|o| o == "noexec")
        && !matches!(fs.next(), None | Some("tmpfs" | "ramfs" | "overlay"))
        && fs
            .nth(1)
            .is_some_and(|opts| opts.split(',').any(|o| o == "rw"))
}

fn protected(path: &Path) -> io::Result<()> {
    for dir in path.ancestors() {
        let m = dir.symlink_metadata()?;
        if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err(io::Error::other(format!(
                "Unsafe installation directory {}",
                dir.display()
            )));
        }
    }
    Ok(())
}

fn matches_file(path: &Path, content: &str) -> io::Result<bool> {
    match path.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
        Ok(m)
            if m.is_file()
                && m.uid() == 0
                && m.mode() & 0o022 == 0
                && m.len() == content.len() as u64
                && fs::read(path)? == content.as_bytes() =>
        {
            Ok(true)
        }
        _ => Err(io::Error::other(format!(
            "Preserving unmanaged file {}",
            path.display()
        ))),
    }
}

/// Check all destinations before stopping a service or writing to the image.
pub(super) fn preflight() -> io::Result<()> {
    if !offloaded(&fs::read_to_string("/proc/self/mountinfo")?) {
        return Err(io::Error::other(
            "SteamOS requires a writable, executable /opt mount",
        ));
    }
    protected(Path::new("/opt"))?;
    for dir in ["/opt/koi", "/opt/koi/bin"] {
        if let Err(e) = protected(Path::new(dir))
            && e.kind() != io::ErrorKind::NotFound
        {
            return Err(e);
        }
    }
    match Path::new(BIN).symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
        Ok(m) if m.is_file() && m.uid() == 0 && m.mode() & 0o022 == 0 => {}
        Ok(_) => return Err(io::Error::other(format!("Unsafe machine executable {BIN}"))),
    }
    for (path, contents) in FILES {
        let path = Path::new(path);
        protected(
            path.parent()
                .ok_or_else(|| io::Error::other("Missing configuration directory"))?,
        )?;
        matches_file(path, contents)?;
    }
    Ok(())
}

pub(super) fn configure(remove: bool) -> io::Result<()> {
    use std::{
        io::Write,
        os::unix::fs::{OpenOptionsExt, PermissionsExt},
    };
    for (path, contents) in FILES {
        let path = Path::new(path);
        protected(
            path.parent()
                .ok_or_else(|| io::Error::other("Missing configuration directory"))?,
        )?;
        let present = matches_file(path, contents)?;
        if remove && present {
            fs::remove_file(path)?;
        } else if !remove && !present {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)?;
            let result = file
                .write_all(contents.as_bytes())
                .and_then(|_| file.set_permissions(fs::Permissions::from_mode(0o644)))
                .and_then(|_| file.sync_all());
            if let Err(e) = result {
                let _ = fs::remove_file(path);
                return Err(e);
            }
        }
    }
    Ok(())
}

#[test]
fn requires_distinct_executable_opt_mount() {
    assert!(offloaded(
        "1 0 1:1 /.steamos/offload/opt /opt rw,relatime - ext4 /dev/example rw"
    ));
    for row in [
        "1 0 1:1 / / rw",
        "1 0 1:1 / /opt ro - ext4 /dev/example rw",
        "1 0 1:1 / /opt rw,noexec - ext4 /dev/example rw",
        "1 0 1:1 / /opt rw - ext4 /dev/example ro",
        "1 0 1:1 / /opt rw - tmpfs tmpfs rw",
        "1 0 1:1 / /opt rw - ext4 /dev/example rw\n2 0 1:2 / /opt ro - tmpfs tmpfs ro",
        "1 0 1:1 / /optional rw",
    ] {
        assert!(!offloaded(row));
    }
}

#[test]
fn unrelated_configuration_is_never_claimed() {
    assert!(matches_file(Path::new("/proc/self/exe"), "unowned").is_err());
    assert!(matches_file(Path::new("/proc/version"), "unowned").is_err());
    assert!(protected(Path::new("/tmp")).is_err());
}

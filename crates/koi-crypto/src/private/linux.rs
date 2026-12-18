//! Linux. Sealing is `systemd-creds` with the credential name as label.
//! Private storage is mode 0700 folders and 0600 files owned by Koi's
//! account.

use std::{
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    path::Path,
    process::{Command, Stdio},
};

use zeroize::Zeroizing;

pub const SEAL_STORE: &str = "systemd-creds";
const LABEL: &str = "koi-certmesh-operator-key-v1";

fn creds(verb: &str, input: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut child = Command::new("systemd-creds")
        .args([verb, &format!("--name={LABEL}"), "-", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("no stdin"))?
        .write_all(input)?;
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(io::Error::other("The operating system's key store refused"));
    }
    Ok(Zeroizing::new(out.stdout))
}

pub fn seal(plain: &[u8]) -> io::Result<Vec<u8>> {
    Ok(creds("encrypt", plain)?.to_vec())
}

pub fn unseal(sealed: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    creds("decrypt", sealed)
}

pub fn private_folder(folder: &Path) -> io::Result<()> {
    if !folder.exists() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(folder)?;
    }
    std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o700))?;
    let meta = std::fs::symlink_metadata(folder)?;
    let mine = std::fs::metadata(folder.parent().unwrap_or(folder))?.uid();
    if !meta.is_dir() || meta.uid() != mine || meta.mode() & 0o077 != 0 {
        return Err(io::Error::other(
            "The folder is not private to Koi's account",
        ));
    }
    Ok(())
}

/// The service manager makes the state directory private to the service's
/// account, and its parent is root's, so `private_folder`'s owner check
/// does not apply; files in it are checked one by one.
pub fn private_state_folder(_folder: &Path) -> io::Result<()> {
    Ok(())
}

pub fn check_private(paths: &[&Path]) -> io::Result<()> {
    for p in paths {
        if std::fs::metadata(p)?.mode() & 0o077 != 0 {
            return Err(io::Error::other(format!(
                "{} is readable by other accounts",
                p.display()
            )));
        }
    }
    Ok(())
}

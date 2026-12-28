//! OS envelope keys only. The platform never sees journal content.
//! A configured provider must succeed, including on subsequent starts.
#[cfg(any(windows, target_os = "linux"))]
use std::io::Write;
use std::{
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

type Key = Zeroizing<[u8; 32]>;
pub trait KeySealer {
    fn load(&self) -> io::Result<Key>;
}

pub const CREDENTIAL: &str = "koi-journal.key";
pub const HOST_BLOB: &str = "koi-journal.cred";
pub(super) const REQUEST: &str = "koi-seal.request";
#[cfg(windows)]
const WINDOWS_BLOB: &str = "koi-journal.dpapi";

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "unavailable or invalid Koi journal credential",
    )
}

fn read_file(path: &Path, limit: u64) -> io::Result<Zeroizing<Vec<u8>>> {
    let meta = path.symlink_metadata()?;
    if !meta.is_file() || meta.len() > limit {
        return Err(invalid());
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(limit as usize + 1));
    fs::File::open(path)?
        .take(limit + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit || bytes.is_empty() {
        return Err(invalid());
    }
    Ok(bytes)
}

fn raw(bytes: &[u8]) -> io::Result<Key> {
    let mut key = Zeroizing::new([0; 32]);
    if bytes.len() != key.len() {
        return Err(invalid());
    }
    key.copy_from_slice(bytes);
    Ok(key)
}

pub struct SystemdCredential(pub PathBuf);
impl KeySealer for SystemdCredential {
    fn load(&self) -> io::Result<Key> {
        if !self.0.is_absolute() {
            return Err(invalid());
        }
        let path = self.0.join(CREDENTIAL);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if path.symlink_metadata()?.mode() & 0o077 != 0 {
                return Err(invalid());
            }
        }
        raw(&read_file(&path, 32)?)
    }
}

#[cfg(any(windows, target_os = "linux"))]
fn publish_once(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path.parent().ok_or_else(invalid)?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    temp.persist_noclobber(path).map_err(|e| e.error)?;
    #[cfg(unix)]
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

#[cfg(any(windows, target_os = "linux"))]
fn pipe(mut command: std::process::Command, input: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    use std::process::Stdio;
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let sent = child.stdin.take().ok_or_else(invalid)?.write_all(input);
    let result = child.wait_with_output()?;
    let bytes = Zeroizing::new(result.stdout);
    sent?;
    if !result.status.success() || bytes.is_empty() || bytes.len() > 16384 {
        return Err(invalid());
    }
    Ok(bytes)
}

#[cfg(windows)]
struct Dpapi(PathBuf);
#[cfg(windows)]
impl Dpapi {
    fn transform(protect: bool, input: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
        // Only a fixed script is passed in argv. The SYSTEM task creates its
        // own CurrentUser blob. An interactive installer's profile is unrelated.
        let operation = if protect { "Protect" } else { "Unprotect" };
        let script = format!(
            r#"$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Security
$b=New-Object System.IO.MemoryStream
[Console]::OpenStandardInput().CopyTo($b)
$r=[Security.Cryptography.ProtectedData]::{operation}($b.ToArray(),$null,[Security.Cryptography.DataProtectionScope]::CurrentUser)
[Console]::OpenStandardOutput().Write($r,0,$r.Length)"#
        );
        let mut cmd = super::common::system_command("powershell");
        cmd.args(["-NoProfile", "-NonInteractive", "-Command", &script]);
        pipe(cmd, input)
    }

    fn provision(&self) -> io::Result<()> {
        let key = Zeroizing::new(rand::random::<[u8; 32]>());
        let wrapped = Self::transform(true, key.as_slice())?;
        publish_once(&self.0, &wrapped)
    }
}
#[cfg(windows)]
impl KeySealer for Dpapi {
    fn load(&self) -> io::Result<Key> {
        raw(&Self::transform(false, &read_file(&self.0, 16384)?)?)
    }
}

#[cfg(target_os = "linux")]
fn host_credential() -> io::Result<Zeroizing<Vec<u8>>> {
    let mut cmd = super::common::system_command("systemd-creds");
    cmd.args([
        "encrypt",
        "--with-key=host",
        &format!("--name={CREDENTIAL}"),
        "-",
        "-",
    ]);
    let key = Zeroizing::new(rand::random::<[u8; 32]>());
    pipe(cmd, key.as_slice())
}

pub fn install_note(adapter: super::lifecycle::Installer) -> io::Result<&'static str> {
    use super::lifecycle::Installer;
    match adapter {
        Installer::Windows => {
            Ok("Seal the journal using CurrentUser DPAPI at first SYSTEM task startup.")
        }
        Installer::Systemd | Installer::Immutable => {
            Ok("Use systemd-creds --with-key=host and LoadCredentialEncrypted=koi-journal.key.")
        }
        _ => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "journal sealing requires Windows or the systemd machine installer",
        )),
    }
}

/// Provision only wrapped data. The caller verifies eligibility and elevation.
/// Never replace a missing key beside an existing encrypted journal.
pub(crate) fn provision(
    root: &Path,
    ensure_legacy: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let path = root.join(HOST_BLOB);
        if !path.try_exists()? {
            ensure_legacy()?;
            publish_once(&path, &host_credential()?)?;
        }
        read_file(&path, 16384)?;
        Ok(())
    }
    #[cfg(windows)]
    {
        if !root.join(WINDOWS_BLOB).try_exists()? {
            ensure_legacy()?;
        }
        let path = root.join(REQUEST);
        if !path.try_exists()? {
            publish_once(&path, b"dpapi-current-user-v1\n")?;
        }
        Ok(())
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (root, ensure_legacy);
        Err(io::ErrorKind::Unsupported.into())
    }
}

pub(crate) fn open(
    root: &Path,
    required: bool,
    _ensure_legacy: impl FnOnce() -> io::Result<()>,
) -> io::Result<Option<Key>> {
    #[cfg(windows)]
    {
        let dpapi = Dpapi(root.join(WINDOWS_BLOB));
        if !dpapi.0.try_exists()? {
            if !required && !root.join(REQUEST).try_exists()? {
                return Ok(None);
            }
            _ensure_legacy()?;
            dpapi.provision()?;
        }
        dpapi.load().map(Some)
    }
    #[cfg(target_os = "linux")]
    {
        let required = required || root.join(HOST_BLOB).try_exists()?;
        let source = std::env::var_os("CREDENTIALS_DIRECTORY")
            .map(PathBuf::from)
            .map(SystemdCredential);
        if let Some(provider) = source
            && (required || provider.0.join(CREDENTIAL).try_exists()?)
        {
            return provider.load().map(Some);
        }
        if required {
            return Err(invalid());
        }
        Ok(None)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = root;
        if required {
            return Err(io::ErrorKind::Unsupported.into());
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sealing_requires_exactly_one_private_binary_key() {
        let dir = tempfile::tempdir().unwrap();
        let provider = SystemdCredential(dir.path().into());
        let path = dir.path().join(CREDENTIAL);
        assert!(provider.load().is_err());
        for size in [0, 31, 33, 1024] {
            fs::write(&path, vec![42; size]).unwrap();
            assert!(provider.load().is_err());
        }
        fs::write(&path, [42; 32]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(provider.load().is_err());
            fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        }
        assert!(provider.load().unwrap().as_slice() == [42; 32]);
        assert!(install_note(crate::platform::lifecycle::Installer::OpenRc).is_err());
        let unit = crate::platform::linux::machine_unit(
            "/usr/bin/koi",
            "/var/lib/koi",
            &crate::platform::lifecycle::Options {
                sealed: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(
            unit.contains(
                "LoadCredentialEncrypted=koi-journal.key:/var/lib/koi/koi-journal.cred\n"
            )
        );
        assert!(unit.contains("NoNewPrivileges=yes\n"));
    }

    #[cfg(windows)]
    #[test]
    fn sealing_real_dpapi_round_trip_and_no_key_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let blob = root.join(WINDOWS_BLOB);
        assert!(open(root, false, || panic!()).unwrap().is_none());
        assert!(provision(root, || Err(invalid())).is_err());
        assert!(!root.join(REQUEST).exists());
        provision(root, || Ok(())).unwrap();
        assert!(!blob.exists());
        let key = open(root, false, || Ok(())).unwrap().unwrap();
        let mut bytes = fs::read(&blob).unwrap();
        assert!(!bytes.windows(32).any(|w| w == key.as_slice()));
        assert!(key == open(root, true, || panic!()).unwrap().unwrap());
        bytes[0] ^= 1;
        fs::write(&blob, &bytes).unwrap();
        assert!(open(root, false, || panic!()).is_err());
        assert_eq!(bytes, fs::read(&blob).unwrap());
        fs::remove_file(&blob).unwrap();
        assert!(open(root, false, || Err(invalid())).is_err());
        assert!(!blob.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires systemd-creds, disposable host identity and empty credential directory"]
    fn sealing_systemd_credential_round_trip_in_disposable_container() {
        assert_eq!(
            std::env::var_os("KOI_TEST_DISPOSABLE_SYSTEMD").as_deref(),
            Some(std::ffi::OsStr::new("1"))
        );
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        assert!(provision(root, || Err(invalid())).is_err());
        provision(root, || Ok(())).unwrap();
        let wrapped = fs::read(root.join(HOST_BLOB)).unwrap();
        provision(root, || panic!()).unwrap();
        assert_eq!(wrapped, fs::read(root.join(HOST_BLOB)).unwrap());
        let mut cmd = super::super::common::system_command("systemd-creds");
        cmd.args(["decrypt", "--name=koi-journal.key", "-", "-"]);
        let key = pipe(cmd, &wrapped).unwrap();
        assert_eq!(key.len(), 32);
        let path =
            PathBuf::from(std::env::var_os("CREDENTIALS_DIRECTORY").unwrap()).join(CREDENTIAL);
        assert!(open(root, false, || panic!()).is_err());
        publish_once(&path, &key).unwrap();
        assert!(open(root, false, || panic!()).unwrap().unwrap().as_slice() == key.as_slice());
        assert!(
            open(dir.path().join("fresh").as_path(), false, || panic!())
                .unwrap()
                .unwrap()
                .as_slice()
                == key.as_slice()
        );
    }
}

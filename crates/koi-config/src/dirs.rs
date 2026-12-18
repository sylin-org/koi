//! Explicit preparation of the daemon-owned data root.

use std::io;
use std::path::Path;

/// Create and secure the exact data root selected by the composition host.
///
/// Domain repositories create their own children when they commit domain
/// state. This boundary only establishes the private parent they share; it
/// never consults ambient path policy and never manufactures a config file.
///
/// `local` is how the host makes it private on Windows (review M6); other
/// platforms set mode 0700.
pub fn prepare_data_root(
    data_dir: &Path,
    local: koi_common::persist::LocalPrivacy,
) -> io::Result<()> {
    std::fs::create_dir_all(data_dir)?;
    restrict_data_root(data_dir, local)
}

#[cfg(unix)]
fn restrict_data_root(
    data_dir: &Path,
    _local: koi_common::persist::LocalPrivacy,
) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    std::fs::set_permissions(data_dir, std::fs::Permissions::from_mode(0o700))
}

/// Review M6: as the host makes folders private for local administration:
/// `koi_crypto::private::LOCAL`, owned by Koi's account by SID from the
/// process token and admitting it, Local System and an elevated
/// administrator, with a link at the name or another owner refused.
#[cfg(windows)]
fn restrict_data_root(data_dir: &Path, local: koi_common::persist::LocalPrivacy) -> io::Result<()> {
    (local.folder)(data_dir)
}

#[cfg(not(any(unix, windows)))]
fn restrict_data_root(
    _data_dir: &Path,
    _local: koi_common::persist::LocalPrivacy,
) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepares_only_the_injected_root() {
        let root = std::env::temp_dir().join(format!(
            "koi-explicit-data-root-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock after epoch")
                .as_nanos()
        ));

        prepare_data_root(&root, crate::TEST_LOCAL).expect("prepare root");
        assert!(root.is_dir());
        assert_eq!(std::fs::read_dir(&root).expect("read root").count(), 0);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&root)
                    .expect("root metadata")
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
        }
        std::fs::remove_dir_all(root).expect("remove root");
    }
}

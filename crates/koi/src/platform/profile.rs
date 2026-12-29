//! A machine install remembers the Operator access requirement across upgrades.
//! Presence is meaningful even for an empty file. Never silently ignore a bad marker.
use std::{fs, io, path::Path};

const MARKER: &str = "require-operator-token";

pub(crate) fn enabled(root: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(root.join(MARKER)) {
        Ok(meta) if meta.is_file() => Ok(true),
        Ok(_) => Err(io::Error::other("invalid Operator protection marker")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

pub(crate) fn persist(root: &Path) -> io::Result<()> {
    if !enabled(root)? {
        fs::File::create_new(root.join(MARKER))?.sync_all()?;
        #[cfg(unix)]
        fs::File::open(root)?.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn marker_is_persistent_and_fails_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        assert!(!enabled(dir).unwrap());
        persist(dir).unwrap();
        persist(dir).unwrap();
        assert!(enabled(dir).unwrap());
        fs::remove_file(dir.join(MARKER)).unwrap();
        fs::create_dir(dir.join(MARKER)).unwrap();
        assert!(persist(dir).is_err() && enabled(dir).is_err());
    }
}

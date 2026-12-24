//! A machine install remembers the Operator access requirement across upgrades.
//! Presence is meaningful even for an empty file. Never silently ignore a bad marker.
use super::{SystemTrustError, install::InstallPlan};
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

pub(crate) fn protect_command(command: &str) -> Result<String, SystemTrustError> {
    let (prefix, args) = command.split_once(" serve --bind ").ok_or_else(|| {
        SystemTrustError::Unsupported("cannot protect this service definition".into())
    })?;
    Ok(format!("{prefix} serve --require-token --bind {args}"))
}

pub(crate) fn preview(plan: &mut InstallPlan) -> Result<(), SystemTrustError> {
    if !matches!(
        plan.adapter_id.as_str(),
        "windows" | "linux-default" | "linux-immutable"
    ) {
        return Err(SystemTrustError::Unsupported(
            "automatic Operator protection requires the Windows or systemd installer".into(),
        ));
    }
    plan.unit_or_task_preview = protect_command(&plan.unit_or_task_preview)?;
    if plan.adapter_id == "windows" {
        plan.notes
            .push("Restrict the machine state directory to SYSTEM and administrators.".into());
    }
    plan.notes.push(format!("Require an Operator token after every start. Keep {}/{} and the token private. Reconfigure API consumers before switching.", plan.data_dir, MARKER));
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
    #[test]
    fn preview_protects_only_supported_machine_services() {
        use super::super::{PlatformAdapter, install::InstallScope, windows::WindowsAdapter};
        let mut plan = WindowsAdapter::new().plan_install(InstallScope::Machine, false);
        preview(&mut plan).unwrap();
        assert!(
            plan.unit_or_task_preview
                .contains(" serve --require-token --bind ")
        );
        let unit = super::super::linux::render_linux_machine_service_unit(
            "/usr/bin/koi",
            "/var/lib/koi",
            false,
        );
        assert!(
            protect_command(&unit)
                .unwrap()
                .contains("ExecStart=/usr/bin/koi serve --require-token --bind ")
        );
        plan.adapter_id = "freebsd".into();
        assert!(preview(&mut plan).is_err());
        assert!(protect_command("other").is_err());
    }
}

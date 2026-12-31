//! Installation policy. The public preview is descriptive. Only a freshly
//! resolved installation can authorize native effects.
use super::{
    PlatformAdapter, SystemTrustError as Error, common,
    install::{InstallPlan, InstallScope},
    linux, profile, seal,
};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Installer {
    Systemd,
    Immutable,
    OpenRc,
    Runit,
    FreeBsd,
    NixOs,
    Guix,
    Windows,
    Launchd,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub relaxed: bool,
    pub token: bool,
    pub sealed: bool,
    pub account: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Automatic,
    CopyOnly,
    Manual,
    External,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Placement {
    Package,
    Standalone,
    External,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    kind: Installer,
    pub(crate) plan: InstallPlan,
    pub(crate) source: PathBuf,
    pub(crate) mode: Mode,
    pub(crate) placement: Placement,
    pub(crate) options: Options,
    pub(crate) task_command: Option<String>,
}

impl Resolved {
    pub fn preview(&self) -> &InstallPlan {
        &self.plan
    }
    pub fn mode(&self) -> Mode {
        self.mode
    }
    pub fn options(&self) -> &Options {
        &self.options
    }
}
fn unsupported(reason: impl Into<String>) -> Error {
    Error::Unsupported(reason.into())
}

impl Installer {
    fn systemd(self, scope: InstallScope) -> bool {
        matches!(self, Self::Systemd | Self::Immutable)
            || (self == Self::NixOs && scope == InstallScope::User)
    }
    fn package_aware(self) -> bool {
        matches!(
            self,
            Self::Systemd | Self::Immutable | Self::OpenRc | Self::Runit
        )
    }
    fn placement(
        self,
        scope: InstallScope,
        source: &Path,
        alternate_exists: bool,
    ) -> Result<Placement, Error> {
        if self == Self::Guix {
            return Ok(Placement::External);
        }
        if scope == InstallScope::User || !self.package_aware() {
            return Ok(Placement::Standalone);
        }
        if alternate_exists {
            return Err(unsupported(
                "Conflicting Koi installations. Use one installation method. See docs/MIGRATION.md.",
            ));
        }
        Ok(
            if linux::machine_executable(Some(source)) == Path::new(linux::PACKAGED) {
                Placement::Package
            } else {
                Placement::Standalone
            },
        )
    }
    fn mode(self, scope: InstallScope, opts: &Options) -> Result<Mode, Error> {
        let machine = scope == InstallScope::Machine;
        if self == Self::Guix {
            if !machine || opts != &Options::default() {
                return Err(unsupported(linux::GUIX_INSTALL));
            }
            return Ok(Mode::External);
        }
        let native = self.systemd(scope);
        if (opts.token || opts.sealed) && !(machine && (native || self == Self::Windows)) {
            return Err(unsupported(
                "Operator protection and journal sealing require a Windows or systemd machine install",
            ));
        }
        if opts.account.is_some() {
            if !machine || !native {
                return Err(unsupported(
                    "--service-user requires a systemd machine unit",
                ));
            }
            return Ok(Mode::Manual);
        }
        if !machine && matches!(self, Self::OpenRc | Self::Runit | Self::FreeBsd) {
            return Ok(Mode::CopyOnly);
        }
        Ok(Mode::Automatic)
    }
}

pub fn resolve(
    adapter: &dyn PlatformAdapter,
    scope: InstallScope,
    source: &Path,
    mut options: Options,
) -> Result<Resolved, Error> {
    let kind = adapter.installer();
    let machine = scope == InstallScope::Machine;
    let mut plan = adapter.plan_install(scope, options.relaxed);
    let inspect_state = machine && !matches!(kind, Installer::Guix | Installer::Launchd);
    if inspect_state {
        reject_redirects(Path::new(&plan.data_dir))?;
    }
    let mut task_command = None;
    let mut alternate = false;
    if machine && kind.package_aware() {
        // A standalone install on OSTree may resolve into /var. Keep that
        // adapter-selected location both for placement and conflict detection.
        let standalone = adapter.machine_binary_path();
        let (destination, other) = linux::machine_paths(source, &standalone);
        alternate = match other.symlink_metadata() {
            Ok(_) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(e.into()),
        };
        plan.binary_path = destination.display().to_string();
    }
    let placement = kind.placement(scope, source, alternate)?;
    if placement == Placement::Package {
        plan.notes.push("Package-owned executable. Restart the service after package upgrades. Remove the service before removing the package.".into())
    }
    if kind == Installer::Launchd {
        plan = super::macos::resolved_plan(scope, options.relaxed)?;
    } else if !machine && kind != Installer::Guix {
        let (bin, data) = user_paths(kind)?;
        plan.binary_path = bin.display().to_string();
        plan.data_dir = data.display().to_string();
    }
    if inspect_state {
        if common::is_process_elevated() {
            let data = Path::new(&plan.data_dir);
            options.token |= profile::enabled(data)?;
            options.sealed |= data
                .join(if kind == Installer::Windows {
                    seal::REQUEST
                } else {
                    seal::HOST_BLOB
                })
                .try_exists()?;
        } else {
            plan.notes.push("Existing protection requires elevated inspection. Recheck the plan as administrator before applying.".into());
        }
    }
    let mode = kind.mode(scope, &options)?;
    if options.token {
        plan.notes.push("Require an Operator token after every start. Keep the token and machine state private.".into())
    }
    if options.sealed {
        plan.notes.push(seal::install_note(kind)?.into());
    }
    let bin = &plan.binary_path;
    let data = &plan.data_dir;
    if kind.systemd(scope) {
        plan.unit_or_task_preview = if machine {
            linux::machine_unit(bin, data, &options)?
        } else {
            linux::render_linux_user_service_unit(bin, data)
        };
    } else if kind == Installer::Windows {
        let command = super::windows::task_command(bin, data, scope, &options);
        plan.unit_or_task_preview = super::windows::task_preview(scope, bin, &command);
        task_command = Some(command);
    } else if machine {
        match kind {
            Installer::OpenRc => {
                plan.unit_or_task_preview =
                    linux::openrc::render_openrc_service_script(bin, data, options.relaxed)
            }
            Installer::Runit => {
                plan.unit_or_task_preview =
                    linux::runit::render_runit_run_script(bin, data, options.relaxed)
            }
            _ => {}
        }
    } else if mode == Mode::CopyOnly {
        let args = common::render_serve_args(scope, &shell_word(data), false);
        plan.unit_or_task_preview = format!("{} {}", shell_word(bin), args.join(" "));
        plan.notes.push(
            "Apply copies the executable. Start this command manually in your session.".into(),
        );
    }
    if mode == Mode::Manual {
        plan.notes.push(format!("Manual unit only. Create the dedicated account, grant it exclusive access to {data}, install the rendered unit and provision system trust separately."));
    }
    Ok(Resolved {
        kind,
        plan,
        source: source.into(),
        options,
        placement,
        mode,
        task_command,
    })
}

fn shell_word(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}
fn user_paths(kind: Installer) -> Result<(PathBuf, PathBuf), Error> {
    if kind == Installer::Windows {
        let base = common::user_directory("LOCALAPPDATA")?.join("Koi");
        Ok((base.join("bin").join("koi.exe"), base.join("data")))
    } else {
        let home = common::user_directory("HOME")?;
        Ok((home.join(".local/bin/koi"), home.join(".local/share/koi")))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Effect {
    Done(String),
    Retained(String),
    Failed { operation: String, reason: String },
}
#[derive(Debug, Default)]
pub struct Cleanup(pub Vec<Effect>);
impl Cleanup {
    pub fn push(&mut self, label: String) {
        self.0.push(Effect::Done(label))
    }
    pub fn retained(&mut self, label: String) {
        self.0.push(Effect::Retained(label))
    }
    pub fn complete(&self) -> bool {
        !self.0.iter().any(|s| matches!(s, Effect::Failed { .. }))
    }
    pub fn record(&mut self, operation: String, result: Result<(), Error>) {
        match result {
            Ok(()) => self.push(operation),
            Err(error) => self.0.push(Effect::Failed {
                operation,
                reason: error.to_string(),
            }),
        }
    }
}
impl From<Vec<String>> for Cleanup {
    fn from(labels: Vec<String>) -> Self {
        Self(labels.into_iter().map(Effect::Done).collect())
    }
}

#[derive(Debug)]
pub(crate) struct ManagedFile {
    path: PathBuf,
    receipt: PathBuf,
}
impl ManagedFile {
    fn owned(&self) -> Result<bool, Error> {
        reject_redirects(&self.path)?;
        reject_redirects(&self.receipt)?;
        Ok(common::recorded_digest(&self.path, &self.receipt)?.is_some())
    }
    fn check_replace(&self) -> Result<(), Error> {
        if !self.owned()? && self.path.try_exists()? {
            return Err(unsupported(format!(
                "Preserved unrecorded file {}. Review it before replacing it.",
                self.path.display()
            )));
        }
        Ok(())
    }
    fn remove(&self, steps: &mut Cleanup) -> Result<(), Error> {
        if self.owned()? {
            common::remove_if_present(&self.path)?;
            common::remove_if_present(&self.receipt)?;
            steps.push(format!("Removed {}", self.path.display()))
        } else if self.path.try_exists()? {
            steps.retained(format!("Unrecorded file {}", self.path.display()))
        } else {
            common::remove_if_present(&self.receipt)?;
        }
        Ok(())
    }
}
fn reject_redirects(path: &Path) -> Result<(), Error> {
    for parent in path.ancestors().filter(|p| !p.as_os_str().is_empty()) {
        match parent.symlink_metadata() {
            Ok(meta) => {
                #[cfg(windows)]
                let redirected = {
                    use std::os::windows::fs::MetadataExt;
                    meta.file_attributes() & 0x400 != 0
                };
                #[cfg(not(windows))]
                let redirected = meta.is_symlink();
                if redirected {
                    return Err(unsupported(format!(
                        "Unexpected redirect at {}",
                        parent.display()
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}
fn executable(kind: Installer, bin: &Path, data: &Path) -> ManagedFile {
    let name = if kind == Installer::OpenRc {
        "openrc-binary.sha256"
    } else {
        "installed-binary.sha256"
    };
    ManagedFile {
        path: bin.into(),
        receipt: data.join(name),
    }
}

impl Resolved {
    pub(crate) fn report(&self, steps: Vec<String>) -> common::InstallApplyReport {
        let plan = &self.plan;
        common::InstallApplyReport {
            adapter_id: plan.adapter_id.clone(),
            scope: plan.scope,
            os: plan.os,
            installed_binary: plan.binary_path.clone(),
            data_dir: plan.data_dir.clone(),
            service_name: plan.service_name.clone(),
            steps,
        }
    }
    pub(crate) fn copy_only(&self) -> Result<common::InstallApplyReport, Error> {
        if self.mode != Mode::CopyOnly {
            return Err(unsupported("Expected a session installation"));
        }
        let mut steps = Vec::new();
        if self.install_binary()? {
            steps.push(format!("Installed binary to {}", self.plan.binary_path))
        }
        steps.push(format!(
            "Start manually with {}",
            self.plan.unit_or_task_preview
        ));
        Ok(self.report(steps))
    }
    pub(crate) fn install_binary(&self) -> Result<bool, Error> {
        let bin = Path::new(&self.plan.binary_path);
        if self.placement != Placement::Standalone || common::same_path(&self.source, bin) {
            return Ok(false);
        }
        let data = Path::new(&self.plan.data_dir);
        let file = executable(self.kind, bin, data);
        file.check_replace()?;
        common::install_recorded_binary(&self.source, bin, data, &file.receipt)
    }
    pub(crate) fn write_definition(&self, path: &Path) -> Result<(), Error> {
        let file = definition(path, Path::new(&self.plan.data_dir));
        if registration(self.kind, self.plan.scope, Path::new(&self.plan.data_dir))?
            .as_ref()
            .map(|file| file.path.as_path())
            != Some(path)
        {
            return Err(unsupported(
                "Registration destination differs from the resolved installer",
            ));
        }
        file.check_replace()?;
        let bytes = self.plan.unit_or_task_preview.as_bytes();
        common::replace_recorded(path, &file.receipt, &super::sha256_hex(bytes), || {
            common::stage_public_file(path, bytes)
        })
    }
}
fn definition(path: &Path, data: &Path) -> ManagedFile {
    let name = path
        .file_name()
        .expect("native service file")
        .to_string_lossy();
    ManagedFile {
        path: path.into(),
        receipt: data.join(format!("registration-{name}.sha256")),
    }
}
fn registration(
    kind: Installer,
    scope: InstallScope,
    data: &Path,
) -> Result<Option<ManagedFile>, Error> {
    let path: PathBuf = if scope == InstallScope::User {
        if !kind.systemd(scope) {
            return Ok(None);
        }
        common::user_directory("HOME")?.join(".config/systemd/user/koi.service")
    } else {
        match kind {
            Installer::Systemd | Installer::Immutable => "/etc/systemd/system/koi.service",
            Installer::OpenRc => "/etc/init.d/koi",
            Installer::Runit => "/etc/sv/koi/run",
            Installer::FreeBsd => "/usr/local/etc/rc.d/koi",
            Installer::NixOs => "/etc/nixos/koi.nix",
            _ => return Ok(None),
        }
        .into()
    };
    Ok(Some(definition(&path, data)))
}
fn check_native(kind: Installer, scope: InstallScope) -> Result<(), Error> {
    #[cfg(target_os = "linux")]
    if kind.systemd(scope) && !Path::new("/run/systemd/system").is_dir() {
        return Err(unsupported("systemd is unavailable on this host"));
    }
    if kind == Installer::Runit && scope == InstallScope::Machine {
        linux::runit::check_link()?;
    }
    if kind == Installer::Windows {
        super::windows::check_task(scope)?;
    }
    Ok(())
}
pub fn execute(
    adapter: &dyn PlatformAdapter,
    resolved: &Resolved,
    check_unsealed: impl FnOnce(&Path) -> std::io::Result<()>,
) -> Result<common::InstallApplyReport, Error> {
    let plan = &resolved.plan;
    let kind = adapter.installer();
    if !matches!(resolved.mode, Mode::Automatic | Mode::CopyOnly) {
        return Err(unsupported(
            "This installation requires manual configuration",
        ));
    }
    if plan.scope == InstallScope::Machine && !common::is_process_elevated() {
        return Err(Error::ElevationRequired(
            "machine installation requires administrator privileges".into(),
        ));
    }
    if &resolve(
        adapter,
        plan.scope,
        &resolved.source,
        resolved.options.clone(),
    )? != resolved
    {
        return Err(unsupported(
            "Installation prerequisites changed. Review the installation again.",
        ));
    }
    check_native(kind, plan.scope)?;
    let data = Path::new(&plan.data_dir);
    let bin = Path::new(&plan.binary_path);
    if !resolved.source.is_file() {
        return Err(unsupported("Missing installation source"));
    }
    if kind != Installer::Launchd {
        reject_redirects(data)?;
        reject_redirects(bin)?;
        if kind == Installer::NixOs && plan.scope == InstallScope::Machine {
            linux::nixos::check_configuration()?;
        }
        if let Some(file) = registration(kind, plan.scope, data)? {
            file.check_replace()?
        }
        if resolved.placement == Placement::Standalone {
            let file = executable(kind, bin, data);
            if common::same_path(&resolved.source, bin) {
                // An in-place install confers no new authority over the executable.
                file.owned()?;
            } else {
                file.check_replace()?;
            }
        }
    }
    if plan.scope == InstallScope::Machine {
        #[cfg(windows)]
        super::windows::protect_machine_state()?;
        #[cfg(any(target_os = "linux", target_os = "freebsd"))]
        linux::prepare_machine_state(data)?;
        if resolved.options.sealed {
            seal::provision(data, || check_unsealed(data))?;
        }
        if resolved.options.token {
            profile::persist(data)?;
        }
    }
    let mut report = adapter.apply_install_impl(resolved)?;
    if let Some(file) = registration(kind, plan.scope, data)? {
        if !file.owned()? || std::fs::read(&file.path)? != plan.unit_or_task_preview.as_bytes() {
            return Err(unsupported(
                "The registered service definition differs from the approved plan",
            ));
        }
        report
            .steps
            .push("Verified registered service definition".into());
    }
    if Path::new(&report.installed_binary) != bin || Path::new(&report.data_dir) != data {
        return Err(unsupported("Installed paths differ from the approved plan"));
    }
    if kind == Installer::Windows {
        super::windows::verify_task(resolved)?;
    }
    Ok(report)
}

pub fn check_removal(adapter: &dyn PlatformAdapter) -> Result<(), Error> {
    if adapter.installer() == Installer::Guix {
        return Err(unsupported(
            "Remove the koi package and Shepherd service from the Guix operating-system configuration and reconfigure. Keep the state directory for recovery.",
        ));
    }
    Ok(())
}
pub(crate) fn remove(adapter: &dyn PlatformAdapter, scope: InstallScope) -> Result<Cleanup, Error> {
    let kind = adapter.installer();
    check_removal(adapter)?;
    if kind == Installer::Launchd {
        return adapter.apply_uninstall_impl(scope);
    }
    check_native(kind, scope)?;
    let (bin, data) = if scope == InstallScope::User {
        user_paths(kind)?
    } else {
        (
            adapter.machine_binary_path(),
            PathBuf::from(adapter.plan_install(scope, false).data_dir),
        )
    };
    let binary = executable(kind, &bin, &data);
    let owned = binary.owned()?;
    let service = registration(kind, scope, &data)?;
    if let Some(service) = &service
        && !service.owned()?
    {
        if service.path.try_exists()? {
            return Err(unsupported(format!(
                "Unrecorded service {} preserved. Review it before removal.",
                service.path.display()
            )));
        }
        if kind == Installer::Runit && linux::runit::check_link()? {
            return Err(unsupported(
                "Enabled runit service has no recorded run script",
            ));
        }
    }
    // Absence is idempotent. Never disable another registration with the
    // same service name just because a conventional path is missing.
    let absent = match service.as_ref() {
        Some(file) => !file.path.try_exists()? && !file.receipt.try_exists()?,
        None => false,
    };
    let mut result = if absent {
        Cleanup::default()
    } else {
        adapter.apply_uninstall_impl(scope)?
    };
    if result.complete() {
        if let Some(service) = service {
            common::remove_if_present(service.receipt)?;
        }
        if owned && kind != Installer::Windows && !kind.systemd(scope) {
            binary.remove(&mut result)?;
        } else if bin.try_exists()? {
            result.retained(format!("Preserved executable {}", bin.display()));
        }
    }
    Ok(result)
}

pub(crate) fn remove_definition(path: &Path, data: &Path) -> Result<(), Error> {
    let file = definition(path, data);
    if file.owned()? {
        common::remove_if_present(path)?;
    } else if path.try_exists()? {
        return Err(unsupported(
            "Refusing to remove an unrecorded service definition",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use InstallScope::{Machine, User};
    use Installer::*;
    use std::fs;

    #[test]
    fn placement_is_independent_of_native_supervision() {
        for kind in [Systemd, Immutable, OpenRc, Runit] {
            for (path, want) in [
                (linux::PACKAGED, Placement::Package),
                ("/tmp/usr/bin/koi", Placement::Standalone),
                (linux::STANDALONE, Placement::Standalone),
            ] {
                assert_eq!(
                    kind.placement(Machine, Path::new(path), false).unwrap(),
                    want
                );
                assert!(kind.placement(Machine, Path::new(path), true).is_err());
                assert_eq!(
                    kind.placement(User, Path::new(path), true).unwrap(),
                    Placement::Standalone
                );
            }
        }
        assert_eq!(
            Guix.placement(Machine, Path::new(linux::PACKAGED), false)
                .unwrap(),
            Placement::External
        );
    }

    #[test]
    fn profile_support_is_explicit_for_every_backend() {
        let account = Options {
            account: Some("daemonuser".into()),
            ..Options::default()
        };
        let protected = Options {
            token: true,
            sealed: true,
            ..Options::default()
        };
        for kind in [
            Systemd, Immutable, OpenRc, Runit, FreeBsd, NixOs, Guix, Windows, Launchd,
        ] {
            assert!(kind.mode(User, &account).is_err());
            assert!(kind.mode(User, &protected).is_err());
            assert_eq!(
                kind.mode(Machine, &account).ok(),
                matches!(kind, Systemd | Immutable).then_some(Mode::Manual)
            );
            assert_eq!(
                kind.mode(Machine, &protected).is_ok(),
                matches!(kind, Systemd | Immutable | Windows)
            );
        }
        let unit = linux::machine_unit(linux::PACKAGED, "/var/lib/koi", &protected).unwrap();
        assert!(unit.contains("ExecStart=/usr/bin/koi serve --require-token --bind "));
        assert_eq!(unit.matches("LoadCredentialEncrypted=").count(), 1);
        let task = super::super::windows::task_command("koi.exe", "data", Machine, &protected);
        assert!(task.contains(" serve --require-token --bind "));
    }

    #[test]
    fn service_receipt_controls_replacement_and_removal() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().canonicalize().unwrap();
        let file = definition(&dir.join("run"), &dir);
        fs::write(&file.path, "foreign").unwrap();
        assert!(file.check_replace().is_err());
        assert!(remove_definition(&file.path, &dir).is_err());
        fs::remove_file(&file.path).unwrap();
        let digest = crate::platform::sha256_hex(b"ours");
        common::replace_recorded(&file.path, &file.receipt, &digest, || {
            common::stage_public_file(&file.path, b"ours")
        })
        .unwrap();
        let other = dir.join("local.conf");
        fs::write(&other, "foreign").unwrap();
        assert!(file.owned().unwrap());
        fs::write(&file.path, "edited").unwrap();
        assert!(file.owned().is_err());
        assert!(remove_definition(&file.path, &dir).is_err());
        fs::write(&file.path, "ours").unwrap();
        remove_definition(&file.path, &dir).unwrap();
        remove_definition(&file.path, &dir).unwrap();
        assert_eq!(fs::read(&other).unwrap(), b"foreign");
    }

    #[test]
    fn interrupted_replacement_can_resume_on_either_side_of_rename() {
        for after in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let dir = tmp.path().canonicalize().unwrap();
            let binary = executable(Runit, &dir.join("koi"), &dir);
            let src = dir.join("release");
            fs::write(&src, b"v1").unwrap();
            common::install_recorded_binary(&src, &binary.path, &dir, &binary.receipt).unwrap();
            let digest = crate::platform::sha256_hex(b"v2");
            let interrupted =
                common::replace_recorded(&binary.path, &binary.receipt, &digest, || {
                    if after {
                        common::stage_public_file(&binary.path, b"v2")?;
                    }
                    Err(unsupported("interrupted"))
                });
            assert!(interrupted.is_err());
            assert!(binary.owned().unwrap());
            fs::write(&src, b"v2").unwrap();
            common::install_recorded_binary(&src, &binary.path, &dir, &binary.receipt).unwrap();
            assert_eq!(fs::read_to_string(&binary.receipt).unwrap(), digest);
            fs::write(&binary.path, b"external").unwrap();
            assert!(binary.remove(&mut Cleanup::default()).is_err());
            assert_eq!(fs::read(&binary.path).unwrap(), b"external");
        }
    }

    #[test]
    fn registration_failure_cannot_be_relabelled_by_successful_cleanup() {
        let mut report = Cleanup::default();
        report.record("task".into(), Err(unsupported("denied")));
        report.record("firewall".into(), Ok(()));
        assert!(!report.complete());
        assert!(
            matches!(&report.0[..],[Effect::Failed{operation,..},Effect::Done(_)] if operation=="task")
        );
    }
}

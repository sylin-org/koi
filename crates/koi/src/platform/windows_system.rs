//! Row 0.10 on Windows, option B (the owner's ruling, 2026-12-18): Koi's
//! service runs as its own account, `NT SERVICE\koi`, and a small Local
//! System piece, the demand-start service `koi-system`, does only the
//! machine-wide steps Certmesh needs, as the root-run path unit does on
//! Linux:
//!
//! - It installs, replaces and removes the web root of the pinned mesh in
//!   `LocalMachine\Root`.
//! - It sets the NRPT rule for that mesh's suffix only.
//! - It puts into `Disallowed` only authorities under that mesh's suffix
//!   authority that its verified roster refuses.
//!
//! Everything it applies comes from a proof it verifies against the pin an
//! administrator recorded in `%ProgramData%\koi-system`, which only Local
//! System and Administrators may change. The proof Koi stages in its own
//! data folder is untrusted input: it is read bounded, through no link,
//! and can only propose. The step uses no network and reads no other IPC.
//! The arguments `StartService` passes are ignored: any account that may
//! start the step chooses them. So what the step does comes only from this
//! program, the pin and the stage.
//!
//! Koi's service account may start the step and read whether it runs,
//! nothing else (the service's access list, read back at install), and may
//! not change its program. Koi starts it at its own start and after each
//! change to the stage, then reads what it said for `koi status`.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use koi_certmesh::web::branch::SystemStep;
use koi_crypto::private::system_step as files;
use serde_json::{json, Value};
use windows_service::service::{
    ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

/// The step's service.
pub const SERVICE: &str = "koi-system";
const DISPLAY: &str = "Koi system step";
const DESCRIPTION: &str = "Installs Koi Certmesh's web root, name rule and distrust from a proof \
     verified against the mesh an administrator recorded. Koi starts it when its mesh changes; \
     it stops when done.";
/// The argument the installer writes in the step's command line, which only
/// an administrator can change: it selects the step in `main`.
pub const ENTRY: &str = "--koi-system-step";
/// The name rule names Koi's DNS on loopback.
const NAME_RULE_DNS: &str = "127.0.0.1";
/// How long Koi waits for one run of the step. The name rule alone may take
/// PowerShell 30 s.
const STEP_DEADLINE: Duration = Duration::from_secs(120);
/// Win32 ERROR_SERVICE_ALREADY_RUNNING.
const ALREADY_RUNNING: i32 = 1056;
/// Win32 ERROR_SERVICE_DOES_NOT_EXIST.
const NO_SUCH_SERVICE: i32 = 1060;

define_windows_service!(ffi_system_main, system_main);

// ── Where ───────────────────────────────────────────────────────────

/// A known folder, from Windows rather than the environment: an elevated
/// command runs with the person's environment, which they may set.
fn known_folder(id: &windows_sys::core::GUID) -> anyhow::Result<PathBuf> {
    use std::os::windows::ffi::OsStringExt as _;
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::SHGetKnownFolderPath;
    let mut p: windows_sys::core::PWSTR = std::ptr::null_mut();
    // SAFETY: `id` is a valid GUID; a null token means this account; on
    // success `p` is a null-terminated string Windows allocated, read
    // below and freed once with CoTaskMemFree, which also accepts null.
    let path = unsafe {
        let hr = SHGetKnownFolderPath(id, 0, std::ptr::null_mut(), &mut p);
        let path = if hr == 0 && !p.is_null() {
            let mut len = 0;
            while *p.add(len) != 0 {
                len += 1;
            }
            Some(OsString::from_wide(std::slice::from_raw_parts(p, len)))
        } else {
            None
        };
        CoTaskMemFree(p.cast());
        path
    };
    path.map(PathBuf::from)
        .ok_or_else(|| anyhow::anyhow!("Windows did not name a known folder"))
}

fn program_data() -> anyhow::Result<PathBuf> {
    known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_ProgramData)
}

/// The step's folder, which only Local System and Administrators change.
pub fn folder() -> anyhow::Result<PathBuf> {
    Ok(program_data()?.join("koi-system"))
}

/// Where the step reads and writes.
pub struct Paths {
    /// The pin an administrator recorded.
    pub pin: PathBuf,
    /// What the step installed last and the roster it came from.
    pub record: PathBuf,
    /// The authorities the step put in `Disallowed`.
    pub distrust: PathBuf,
    /// What the step said last, for status.
    pub result: PathBuf,
    /// The proof Koi staged, in Koi's data folder: untrusted.
    pub stage: PathBuf,
}

impl Paths {
    pub fn machine() -> anyhow::Result<Paths> {
        let folder = folder()?;
        Ok(Paths {
            pin: folder.join("certmesh.pin"),
            record: folder.join("certmesh-web-root.json"),
            distrust: folder.join("distrusted.json"),
            result: folder.join("last-step.json"),
            stage: program_data()?.join("koi").join("web-root.proof"),
        })
    }
}

// ── The pin ─────────────────────────────────────────────────────────

/// H1 on Windows: an administrator's command (found, join, install
/// `--join`, recover) records the pin of the mesh it founded or joined, the
/// only pin the step trusts. Koi's account cannot change it.
pub fn record_pin(pin_hex: &str) -> anyhow::Result<()> {
    let paths = Paths::machine()?;
    files::system_folder(&folder()?)?;
    files::write_system_file(&paths.pin, format!("{pin_hex}\n").as_bytes())
        .with_context(|| format!("recording the pin in {}", paths.pin.display()))
}

/// Leaving, as an administrator: removes the pin and the stage, then runs
/// the step, which removes what it installed.
pub fn leave() -> Value {
    let Ok(paths) = Paths::machine() else {
        return json!({"pin_record": "no ProgramData folder"});
    };
    let remove = |path: &Path| match std::fs::remove_file(path) {
        Ok(()) => "removed",
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => "none",
        Err(_) => "could not be removed",
    };
    let mut done = json!({
        "pin_record": remove(&paths.pin),
        "staged": remove(&paths.stage),
    });
    done["system_step"] = match kick() {
        Ok(said) => json!(said),
        Err(why) => json!({"ok": false, "said": why}),
    };
    done
}

// ── The step ────────────────────────────────────────────────────────

/// Reads at most what a staged proof can be.
fn bounded(file: std::fs::File) -> anyhow::Result<Vec<u8>> {
    let limit = koi_certmesh::web_root::MAX_STAGED_BYTES as u64;
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut std::io::Read::take(file, limit + 1), &mut bytes)?;
    if bytes.len() as u64 > limit {
        anyhow::bail!("more than a proof can be");
    }
    Ok(bytes)
}

/// The stage Koi's account writes: a plain file, opened through no link at
/// its name, read bounded. `None` when nothing is staged (leaving).
fn read_stage(path: &Path) -> anyhow::Result<Option<Vec<u8>>> {
    use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    const FILE_SHARE_READ: u32 = 1;
    const FILE_SHARE_DELETE: u32 = 4;
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if file.metadata()?.file_attributes()
        & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)
        != 0
    {
        anyhow::bail!(
            "The staged root was refused ({} is not a plain file); nothing was installed",
            path.display()
        );
    }
    bounded(file)
        .map(Some)
        .map_err(|e| anyhow::anyhow!("The staged root was refused ({e}); nothing was installed"))
}

/// The step: installs what a staged proof verified from the pin allows, or
/// with nothing staged removes what it installed. Linux's
/// `koi certmesh install-web-root`, on Windows.
pub fn step(paths: &Paths, dns: &str) -> anyhow::Result<Value> {
    use koi_certmesh::web_root::{web_root_of_staged, Record};
    use koi_trust::{distrust, system_root};
    let before = match files::open_system_file(&paths.record)? {
        Some(file) => Some(
            Record::parse(&bounded(file)?)
                .map_err(|e| anyhow::anyhow!("{}: {e}", paths.record.display()))?,
        ),
        None => None,
    };
    let Some(staged) = read_stage(&paths.stage)? else {
        return remove(paths, before, dns);
    };
    let pin = match files::open_system_file(&paths.pin)? {
        Some(file) => {
            koi_certmesh::document::hash_from_hex(&String::from_utf8_lossy(&bounded(file)?))
                .ok_or_else(|| anyhow::anyhow!("{} holds no pin", paths.pin.display()))?
        }
        None => anyhow::bail!(
            "No administrator recorded this machine's mesh ({} is missing), so nothing was \
             installed. Join or found the mesh again from an Administrator terminal",
            paths.pin.display()
        ),
    };
    let refused = |e: &dyn std::fmt::Display| {
        anyhow::anyhow!("The staged root was refused ({e}); nothing was installed")
    };
    let allowed = web_root_of_staged(&pin, &staged).map_err(|e| refused(&e))?;
    let next = Record::after(before.as_ref(), &allowed)
        .map_err(|e| anyhow::anyhow!("Nothing was changed: {e}"))?;
    let root = allowed.root.as_slice();
    let mut answer = json!({"fingerprint": system_root::fingerprint_hex(root)?});
    let old_root = before.as_ref().and_then(|b| b.root.clone());
    if old_root.as_deref() == Some(root) && system_root::is_installed(root)? {
        answer["web_root"] = json!("unchanged");
    } else {
        system_root::install(root, "koi-certmesh-web-root")?;
        if let Some(old) = old_root.filter(|o| o.as_slice() != root) {
            system_root::uninstall(&old)?;
        }
        answer["web_root"] = json!("installed");
    }
    // The record names what is installed before the rest, so a failure
    // below still leaves it true.
    files::write_system_file(&paths.record, &next.to_bytes())?;
    answer["distrust"] = json!(distrust::apply(&next.distrusted, &paths.distrust)?);
    let rule = koi_dns::name_rule::set(Some(&allowed.suffix), dns)
        .map_err(|e| anyhow::anyhow!("The web root is in place, but {e}"))?;
    answer["name_rule"] = json!(rule);
    Ok(answer)
}

/// Nothing staged: removes the web root the record names, Koi's distrust
/// and the name rule.
fn remove(
    paths: &Paths,
    before: Option<koi_certmesh::web_root::Record>,
    dns: &str,
) -> anyhow::Result<Value> {
    use koi_trust::{distrust, system_root};
    let mut answer = json!({"web_root": "none"});
    if let Some(mut before) = before {
        if let Some(root) = before.root.take() {
            answer["fingerprint"] = json!(system_root::fingerprint_hex(&root)?);
            system_root::uninstall(&root)?;
            answer["web_root"] = json!("removed");
        }
        before.suffix = None;
        before.distrusted.clear();
        files::write_system_file(&paths.record, &before.to_bytes())?;
    }
    answer["distrust"] = json!(distrust::apply(&[], &paths.distrust)?);
    answer["name_rule"] = json!(koi_dns::name_rule::set(None, dns).map_err(anyhow::Error::msg)?);
    Ok(answer)
}

/// One line for status from what the step answered.
fn summary(answer: &Value) -> String {
    let mut said = format!("web root {}", answer["web_root"].as_str().unwrap_or("?"));
    if let Some(rule) = answer["name_rule"].as_str() {
        said.push_str(&format!("; name rule {rule}"));
    }
    if let Some(held) = answer["distrust"]["held"].as_u64() {
        said.push_str(&format!("; {held} distrusted"));
    }
    said
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}

// ── The service ─────────────────────────────────────────────────────

/// `main`, when the command line names [`ENTRY`]: hands this process to the
/// service manager, which runs [`system_main`].
pub fn run() -> anyhow::Result<()> {
    service_dispatcher::start(SERVICE, ffi_system_main).map_err(|e| {
        anyhow::anyhow!(
            "{ENTRY} is the entry of Koi's system step, which only Windows' service manager \
             starts ({e})"
        )
    })
}

/// The step's service: runs the step once, records what it said, stops.
/// What `StartService` passed is ignored (see the module).
fn system_main(_ignored: Vec<OsString>) {
    let Ok(status) = service_control_handler::register(SERVICE, |event| match event {
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    }) else {
        return;
    };
    let report = |state, exit_code| {
        let _ = status.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code,
            checkpoint: 0,
            wait_hint: STEP_DEADLINE,
            process_id: None,
        });
    };
    report(ServiceState::Running, ServiceExitCode::Win32(0));
    let paths = Paths::machine();
    let outcome = paths
        .as_ref()
        .map_err(|e| anyhow::anyhow!("{e}"))
        .and_then(|p| step(p, NAME_RULE_DNS));
    let said = SystemStep {
        ok: outcome.is_ok(),
        at_ms: now_ms(),
        said: match &outcome {
            Ok(answer) => summary(answer),
            Err(e) => format!("{e:#}"),
        },
    };
    if let Ok(paths) = &paths {
        let record = json!({
            "ok": said.ok,
            "at_ms": said.at_ms,
            "said": said.said,
            "answer": outcome.as_ref().ok(),
        });
        let _ = folder()
            .and_then(|f| files::system_folder(&f).map_err(Into::into))
            .and_then(|()| {
                files::write_system_file(&paths.result, &serde_json::to_vec_pretty(&record)?)
                    .map_err(Into::into)
            });
    }
    report(
        ServiceState::Stopped,
        if said.ok {
            ServiceExitCode::Win32(0)
        } else {
            ServiceExitCode::ServiceSpecific(1)
        },
    );
}

/// Koi's service, as its own account: runs the step and waits for it, then
/// reads what it said. A step already running may have read the stage
/// before it changed, so Koi waits for it to stop and starts another.
pub fn kick() -> Result<SystemStep, String> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("the service manager: {e}"))?;
    let service = manager
        .open_service(SERVICE, ServiceAccess::START | ServiceAccess::QUERY_STATUS)
        .map_err(|e| format!("{SERVICE} cannot be opened: {e}"))?;
    let deadline = Instant::now() + STEP_DEADLINE;
    let stopped = || -> Result<(), String> {
        loop {
            let state = service
                .query_status()
                .map_err(|e| format!("{SERVICE}: {e}"))?
                .current_state;
            if state == ServiceState::Stopped {
                return Ok(());
            }
            if Instant::now() > deadline {
                return Err(format!(
                    "{SERVICE} did not finish in {} s",
                    STEP_DEADLINE.as_secs()
                ));
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    };
    let started = now_ms();
    loop {
        stopped()?;
        match service.start::<&str>(&[]) {
            Ok(()) => break,
            Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(ALREADY_RUNNING) => {
            }
            Err(e) => return Err(format!("{SERVICE} did not start: {e}")),
        }
    }
    stopped()?;
    let paths = Paths::machine().map_err(|e| e.to_string())?;
    let bytes = std::fs::read(&paths.result)
        .map_err(|e| format!("{SERVICE} ran but recorded nothing ({e})"))?;
    let said: SystemStep = serde_json::from_slice(&bytes)
        .map_err(|e| format!("{SERVICE} recorded something unreadable ({e})"))?;
    if said.at_ms < started {
        return Err(format!("{SERVICE} ran but recorded nothing new"));
    }
    Ok(said)
}

// ── Install and uninstall ───────────────────────────────────────────

/// At install, as an administrator: makes the step's folder, registers the
/// step's service (or updates it), gives it its access list and reads that
/// back, and checks that its program, quoted on its command line, is in
/// Program Files where Koi's account cannot change it. Any failure stops
/// the install.
pub fn register(bin: &Path) -> anyhow::Result<bool> {
    files::system_folder(&folder()?)?;
    let program_files = known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_ProgramFiles)?;
    if !bin.starts_with(&program_files) {
        anyhow::bail!(
            "Koi's program is at {}, not under {}: the system step runs only a program in \
             Program Files",
            bin.display(),
            program_files.display()
        );
    }
    files::koi_service_cannot_change(bin)?;
    if let Some(parent) = bin.parent() {
        files::koi_service_cannot_change(parent)?;
    }
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )?;
    let info = ServiceInfo {
        name: OsString::from(SERVICE),
        display_name: OsString::from(DISPLAY),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::OnDemand,
        error_control: ServiceErrorControl::Normal,
        executable_path: bin.to_path_buf(),
        launch_arguments: vec![OsString::from(ENTRY)],
        dependencies: vec![],
        // Local System.
        account_name: None,
        account_password: None,
    };
    let access = ServiceAccess::QUERY_STATUS
        | ServiceAccess::QUERY_CONFIG
        | ServiceAccess::CHANGE_CONFIG
        | ServiceAccess::READ_CONTROL
        | ServiceAccess::WRITE_DAC
        | ServiceAccess::DELETE;
    let (service, created) = match manager.open_service(SERVICE, access) {
        Ok(service) => {
            service.change_config(&info)?;
            (service, false)
        }
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(NO_SUCH_SERVICE) => {
            (manager.create_service(&info, access)?, true)
        }
        Err(e) => return Err(e.into()),
    };
    let checked = (|| -> anyhow::Result<()> {
        service.set_description(DESCRIPTION)?;
        // SAFETY: the handle is the open service's, with READ_CONTROL and
        // WRITE_DAC, alive while `service` is.
        unsafe { files::guard_system_service(service.raw_handle()) }?;
        let command = service.query_config()?.executable_path;
        let bin_text = bin.to_string_lossy();
        let quoted = if bin_text.contains([' ', '\t']) {
            format!("\"{bin_text}\" {ENTRY}")
        } else {
            format!("{bin_text} {ENTRY}")
        };
        if command.as_os_str() != std::ffi::OsStr::new(&quoted) {
            anyhow::bail!(
                "{SERVICE}'s command line is not the one Koi set: {}",
                command.display()
            );
        }
        Ok(())
    })();
    if let Err(e) = checked {
        // A service this install made does not outlive its failure.
        if created {
            let _ = service.delete();
        }
        return Err(e);
    }
    println!("  System step registered ({SERVICE}: Local System, started on demand by Koi)");
    Ok(created)
}

/// An install that failed after [`register`] made the step's service:
/// deletes it, so a Local System service does not outlive the install
/// that made it. One that was there before is the earlier install's, which
/// the rollback restores, and stays.
pub fn forget_new() {
    let Ok(manager) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
    else {
        return;
    };
    if let Ok(service) = manager.open_service(SERVICE, ServiceAccess::DELETE) {
        if service.delete().is_ok() {
            eprintln!("  Removed the system step ({SERVICE}) this install had registered");
        }
    }
}

/// At uninstall, as an administrator, with Koi's service stopped: removes
/// the stage and runs the step once, which removes the web root, Koi's
/// distrust and the name rule, then deletes the step's service. The pin
/// stays, as on Linux.
pub fn unregister() -> anyhow::Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service =
        match manager.open_service(SERVICE, ServiceAccess::QUERY_STATUS | ServiceAccess::DELETE) {
            Ok(service) => service,
            Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(NO_SUCH_SERVICE) => {
                return Ok(())
            }
            Err(e) => return Err(e.into()),
        };
    let paths = Paths::machine()?;
    match std::fs::remove_file(&paths.stage) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    match kick() {
        Ok(said) if said.ok => println!("  System step: {}", said.said),
        Ok(said) => println!("  System step failed: {}", said.said),
        Err(why) => println!("  System step did not run: {why}"),
    }
    service.delete()?;
    println!("  System step removed ({SERVICE})");
    Ok(())
}

//! Carrying a whole-machine install through the system's administrator
//! prompt (ADR-049; the owner's ruling, 2026-12-18). A person who chooses
//! the whole machine without administrator rights is not told to start
//! again elevated: Koi asks the system to run it again, with the choice and
//! the flags, and this run shows that run's output.
//!
//! A join string never goes on the new command line, where any program can
//! read it. It travels as `--join -` takes it: on standard input through
//! `sudo` or `pkexec`, and on Windows, where the UAC prompt cannot hand down
//! standard input, through a pipe only this account and administrators can
//! open. That pipe carries the elevated run's output back here too.

use std::ffi::OsString;

/// How the elevated run ended.
pub enum Outcome {
    /// It ran and exited with this code.
    Ran(i32),
    /// The system did not run it: the person declined, or nothing could ask.
    Declined(String),
}

/// The arguments for the elevated run: this run's, with the whole machine
/// made explicit and any join string replaced by `-`, which the elevated
/// run reads from what this run hands it. `--force` goes, since the choice
/// is made.
pub fn relaunch_args(original: &[OsString]) -> Vec<OsString> {
    let mut out = Vec::with_capacity(original.len() + 2);
    let (mut join, mut machine) = (false, false);
    let mut args = original.iter();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--join") => {
                // Its value is the secret, or `-`: neither goes on.
                let _ = args.next();
                out.extend(["--join".into(), "-".into()]);
                join = true;
            }
            Some(a) if a.starts_with("--join=") => {
                out.extend(["--join".into(), "-".into()]);
                join = true;
            }
            Some("--force") => {}
            Some("--machine") => {
                machine = true;
                out.push(arg.clone());
            }
            _ => out.push(arg.clone()),
        }
    }
    if !join && !machine {
        out.push("--machine".into());
    }
    out
}

/// The environment's Koi settings, which `sudo`, `pkexec` and the UAC
/// prompt do not hand down, so that flags set there still apply. Tokens
/// stay behind: an install reads none.
fn forwarded_env() -> Vec<(String, String)> {
    std::env::vars()
        .filter(|(k, _)| k.starts_with("KOI_") && !k.contains("TOKEN"))
        .collect()
}

/// Whether this process already has administrator rights.
pub fn is_elevated() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: geteuid has no preconditions.
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(windows)]
    {
        windows::is_elevated()
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

/// Runs this install again with administrator rights and reports how it
/// went. `secret` is the join string, if any.
pub fn carry(secret: Option<&str>) -> anyhow::Result<()> {
    let original: Vec<OsString> = std::env::args_os().skip(1).collect();
    #[allow(unused_mut)]
    let mut args = relaunch_args(&original);
    // The person who started it stays the operator when another
    // administrator answers the prompt, as sudo and pkexec record on Linux.
    #[cfg(windows)]
    if !original.iter().any(|a| {
        a.to_str()
            .is_some_and(|s| s == "--operator" || s.starts_with("--operator="))
    }) {
        args.push("--operator".into());
        args.push(crate::platform::windows::current_user_sid()?.into());
    }
    println!("For the whole machine Koi needs administrator rights: asking the system for them.");
    #[cfg(unix)]
    let outcome = unix::run(&args, secret)?;
    #[cfg(windows)]
    let outcome = windows::run(&args, secret)?;
    #[cfg(not(any(unix, windows)))]
    let outcome = {
        let _ = (args, secret);
        Outcome::Declined("this system has no administrator prompt Koi knows".into())
    };
    match outcome {
        Outcome::Ran(0) => Ok(()),
        // The elevated run's own output said what failed.
        Outcome::Ran(code) => std::process::exit(code),
        Outcome::Declined(why) => {
            anyhow::bail!("Koi was not given administrator rights: {why}. Nothing was installed")
        }
    }
}

#[cfg(unix)]
mod unix {
    use super::{forwarded_env, Outcome};
    use std::ffi::OsString;
    use std::io::{IsTerminal, Write};
    use std::process::{Command, Stdio};

    fn on_path(tool: &str) -> bool {
        std::env::var_os("PATH")
            .is_some_and(|path| std::env::split_paths(&path).any(|dir| dir.join(tool).is_file()))
    }

    /// `sudo` at a terminal, `pkexec` without one (it asks through the
    /// desktop's agent), and `sudo` again if there is no `pkexec`.
    pub(super) fn run(args: &[OsString], secret: Option<&str>) -> anyhow::Result<Outcome> {
        let exe = std::env::current_exe()?;
        let sudo = on_path("sudo");
        let tool = if std::io::stdin().is_terminal() && sudo {
            "sudo"
        } else if on_path("pkexec") {
            "pkexec"
        } else if sudo {
            "sudo"
        } else {
            return Ok(Outcome::Declined(
                "neither sudo nor pkexec is installed; run it as root".into(),
            ));
        };
        if tool == "sudo" {
            // The prompt first, so a refusal is told apart from an install
            // that ran and failed.
            if !Command::new("sudo").arg("-v").status()?.success() {
                return Ok(Outcome::Declined("sudo did not grant them".into()));
            }
        }
        let mut command = Command::new(tool);
        if tool == "sudo" {
            command.arg("--");
        }
        command.arg("/usr/bin/env");
        for (key, value) in forwarded_env() {
            command.arg(format!("{key}={value}"));
        }
        command.arg(&exe).args(args);
        command.stdin(if secret.is_some() {
            Stdio::piped()
        } else {
            Stdio::inherit()
        });
        let mut child = command.spawn()?;
        if let (Some(secret), Some(mut stdin)) = (secret, child.stdin.take()) {
            writeln!(stdin, "{secret}")?;
        }
        let code = child.wait()?.code().unwrap_or(1);
        // pkexec: 126, the dialog was dismissed; 127, not authorized.
        if tool == "pkexec" && (code == 126 || code == 127) {
            return Ok(Outcome::Declined(format!(
                "pkexec did not grant them (exit {code})"
            )));
        }
        Ok(Outcome::Ran(code))
    }
}

#[cfg(windows)]
mod windows {
    use super::{forwarded_env, Outcome};
    use std::ffi::{c_void, OsStr, OsString};
    use std::io::{Read, Write};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_CANCELLED, ERROR_PIPE_CONNECTED, HANDLE,
        INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, SECURITY_ATTRIBUTES, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Console::{
        SetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
        PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetExitCodeProcess, GetProcessId, OpenProcessToken, WaitForSingleObject,
        INFINITE,
    };
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };

    /// The argument that hands the elevated run its pipe. Only this module
    /// reads it, before the command line is parsed.
    const RELAY: &str = "--koi-elevated-relay=";
    const PIPE_PREFIX: &str = r"\\.\pipe\koi-install-";
    /// `SW_HIDE`: the elevated run's own console stays hidden, since its
    /// output comes back here.
    const SW_HIDE: i32 = 0;
    /// The longest first line the elevated run reads: the forwarded
    /// settings.
    const HEADER_LIMIT: usize = 64 * 1024;

    pub(super) fn is_elevated() -> bool {
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: the pseudo-handle needs no closing; `token` is a valid
        // place for the token handle.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut needed = 0u32;
        // SAFETY: `elevation` is writable for the size given.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenElevation,
                (&mut elevation as *mut TOKEN_ELEVATION).cast(),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut needed,
            )
        };
        // SAFETY: `token` was opened above and is closed once.
        unsafe { CloseHandle(token) };
        ok != 0 && elevation.TokenIsElevated != 0
    }

    /// One argument as the C runtime splits a command line back.
    fn quote(arg: &OsStr, out: &mut String) {
        let arg = arg.to_string_lossy();
        if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
            out.push_str(&arg);
            return;
        }
        out.push('"');
        let mut slashes = 0;
        for c in arg.chars() {
            match c {
                '\\' => slashes += 1,
                '"' => {
                    out.extend(std::iter::repeat_n('\\', slashes * 2 + 1));
                    out.push('"');
                    slashes = 0;
                }
                _ => {
                    out.extend(std::iter::repeat_n('\\', slashes));
                    out.push(c);
                    slashes = 0;
                }
            }
        }
        out.extend(std::iter::repeat_n('\\', slashes * 2));
        out.push('"');
    }

    fn wide(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(Some(0)).collect()
    }

    struct Handle(HANDLE);
    // SAFETY: a pipe handle may be used from another thread; this one is
    // used by one thread at a time and closed once, by its owner.
    unsafe impl Send for Handle {}
    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: the handle is open and owned by this value.
            unsafe { CloseHandle(self.0) };
        }
    }

    fn write_all(pipe: HANDLE, mut bytes: &[u8]) -> bool {
        while !bytes.is_empty() {
            let mut wrote = 0u32;
            // SAFETY: `bytes` is readable for its length.
            let ok = unsafe {
                WriteFile(
                    pipe,
                    bytes.as_ptr(),
                    bytes.len() as u32,
                    &mut wrote,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 || wrote == 0 {
                return false;
            }
            bytes = &bytes[wrote as usize..];
        }
        true
    }

    /// Waits for the elevated run on the pipe, hands it the settings and
    /// the join string only if it is that run, then shows its output.
    fn relay(
        pipe: &Handle,
        child: u32,
        header: String,
        secret: Option<zeroize::Zeroizing<String>>,
    ) {
        // SAFETY: the pipe is open; the call blocks until a client connects.
        let connected = unsafe { ConnectNamedPipe(pipe.0, std::ptr::null_mut()) } != 0
            || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
        if !connected {
            return;
        }
        let mut client = 0u32;
        // SAFETY: the pipe is connected; `client` is a valid out-parameter.
        if unsafe { GetNamedPipeClientProcessId(pipe.0, &mut client) } == 0 || client != child {
            // SAFETY: the pipe is connected.
            unsafe { DisconnectNamedPipe(pipe.0) };
            return;
        }
        if !write_all(pipe.0, format!("{header}\n").as_bytes()) {
            return;
        }
        if let Some(secret) = secret {
            let line = zeroize::Zeroizing::new(format!("{}\n", secret.as_str()));
            if !write_all(pipe.0, line.as_bytes()) {
                return;
            }
        }
        let mut out = std::io::stdout();
        let mut buf = [0u8; 4096];
        loop {
            let mut read = 0u32;
            // SAFETY: `buf` is writable for its length.
            let ok = unsafe {
                ReadFile(
                    pipe.0,
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    &mut read,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 || read == 0 {
                break;
            }
            let _ = out.write_all(&buf[..read as usize]);
            let _ = out.flush();
        }
    }

    pub(super) fn run(args: &[OsString], secret: Option<&str>) -> anyhow::Result<Outcome> {
        let exe = std::env::current_exe()?;
        let name = format!(
            "{PIPE_PREFIX}{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        );
        // Only this account and administrators may open it: the elevated run
        // is this person, or the administrator who answered the prompt.
        let sid = crate::platform::windows::current_user_sid()?;
        let sddl = wide(OsStr::new(&format!("D:P(A;;GA;;;{sid})(A;;GA;;;BA)")));
        let mut descriptor: *mut c_void = std::ptr::null_mut();
        // SAFETY: `sddl` is NUL-terminated and both out-pointers are valid.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let wide_name = wide(OsStr::new(&name));
        // SAFETY: the name is NUL-terminated and `attributes` points at a
        // descriptor that lives until LocalFree below. The first instance
        // flag refuses a name someone else made first.
        let pipe = unsafe {
            CreateNamedPipeW(
                wide_name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                64 * 1024,
                64 * 1024,
                0,
                &attributes,
            )
        };
        // SAFETY: allocated by the conversion above, freed once.
        unsafe { LocalFree(descriptor) };
        if pipe == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error().into());
        }
        let pipe = Handle(pipe);

        let mut parameters = String::new();
        for arg in args {
            quote(arg, &mut parameters);
            parameters.push(' ');
        }
        parameters.push_str(RELAY);
        parameters.push_str(&name);
        let verb = wide(OsStr::new("runas"));
        let file = wide(exe.as_os_str());
        let parameters = wide(OsStr::new(&parameters));
        // SAFETY: an all-zero SHELLEXECUTEINFOW is a valid starting value.
        let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = parameters.as_ptr();
        info.nShow = SW_HIDE;
        // SAFETY: every pointer in `info` lives until the call returns.
        if unsafe { ShellExecuteExW(&mut info) } == 0 {
            // SAFETY: no call between the failure and this read.
            let error = unsafe { GetLastError() };
            if error == ERROR_CANCELLED {
                return Ok(Outcome::Declined(
                    "the administrator prompt was declined".into(),
                ));
            }
            return Err(std::io::Error::from_raw_os_error(error as i32).into());
        }
        let process = Handle(info.hProcess);
        // SAFETY: the process handle is open.
        let child = unsafe { GetProcessId(process.0) };

        let header = serde_json::to_string(
            &forwarded_env()
                .into_iter()
                .collect::<std::collections::BTreeMap<_, _>>(),
        )?;
        let secret = secret.map(|s| zeroize::Zeroizing::new(s.to_owned()));
        let relaying = std::thread::spawn(move || {
            relay(&pipe, child, header, secret);
            pipe
        });
        // SAFETY: the process handle is open.
        unsafe { WaitForSingleObject(process.0, INFINITE) };
        let mut code = 1u32;
        // SAFETY: the process has ended; `code` is a valid out-parameter.
        unsafe { GetExitCodeProcess(process.0, &mut code) };
        // A run that ended before it reached the pipe leaves the relay
        // waiting for a client: one connection from here releases it, and
        // the relay hands nothing to a client that is not that run.
        let _ = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&name);
        let _ = relaying.join();
        Ok(Outcome::Ran(code as i32))
    }

    /// In the elevated run: takes the relay argument out, reads the
    /// forwarded settings, and makes the pipe this run's standard input
    /// (where `--join -` reads) and output. Any other run passes through.
    pub(crate) fn adopt_relay(mut args: Vec<OsString>) -> anyhow::Result<Vec<OsString>> {
        let Some(at) = args
            .iter()
            .position(|a| a.to_str().is_some_and(|s| s.starts_with(RELAY)))
        else {
            return Ok(args);
        };
        let arg = args.remove(at);
        let name = arg.to_str().unwrap_or_default()[RELAY.len()..].to_owned();
        if !name.starts_with(PIPE_PREFIX) {
            anyhow::bail!("not Koi's install pipe: {name}");
        }
        let mut pipe = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&name)?;
        // The first line, byte by byte, so nothing after it is read here.
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            pipe.read_exact(&mut byte)?;
            if byte[0] == b'\n' {
                break;
            }
            line.push(byte[0]);
            if line.len() > HEADER_LIMIT {
                anyhow::bail!("the install pipe's settings are too long");
            }
        }
        let settings: std::collections::BTreeMap<String, String> = serde_json::from_slice(&line)?;
        for (key, value) in settings {
            if key.starts_with("KOI_") && !key.contains("TOKEN") {
                std::env::set_var(key, value);
            }
        }
        let handle = pipe.as_raw_handle() as HANDLE;
        // SAFETY: the handle is open and stays open for the whole run: the
        // file is never closed (forget below).
        unsafe {
            SetStdHandle(STD_INPUT_HANDLE, handle);
            SetStdHandle(STD_OUTPUT_HANDLE, handle);
            SetStdHandle(STD_ERROR_HANDLE, handle);
        }
        std::mem::forget(pipe);
        Ok(args)
    }

    #[cfg(test)]
    mod tests {
        /// The elevated run's command line splits back into the same
        /// arguments, spaces, quotes and trailing backslashes included.
        #[test]
        fn quoted_arguments_split_back() {
            let mut line = String::new();
            for a in ["install", "C:\\Program Files\\x\\", "a \"b\"", ""] {
                super::quote(std::ffi::OsStr::new(a), &mut line);
                line.push(' ');
            }
            assert_eq!(
                line,
                "install \"C:\\Program Files\\x\\\\\" \"a \\\"b\\\"\" \"\" "
            );
        }
    }
}

#[cfg(windows)]
pub(crate) use windows::adopt_relay;

#[cfg(test)]
mod tests {
    use super::relaunch_args;
    use std::ffi::OsString;

    fn args(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    /// The join string never goes on the elevated run's command line, where
    /// any program can read it, in either spelling; the choice made at the
    /// question goes on as `--machine`.
    #[test]
    fn the_elevated_command_line_carries_the_choice_and_never_the_join_string() {
        let secret = "koi1-secret-join-string";
        for given in [
            args(&["install", "--join", secret]),
            args(&["install", &format!("--join={secret}")]),
        ] {
            let carried = relaunch_args(&given);
            assert!(
                carried
                    .iter()
                    .all(|a| !a.to_string_lossy().contains(secret)),
                "{carried:?}"
            );
            assert_eq!(carried, args(&["install", "--join", "-"]));
        }
        assert_eq!(
            relaunch_args(&args(&["--log-level", "debug", "install", "--no-firewall"])),
            args(&[
                "--log-level",
                "debug",
                "install",
                "--no-firewall",
                "--machine"
            ])
        );
        assert_eq!(
            relaunch_args(&args(&["install", "--machine"])),
            args(&["install", "--machine"])
        );
    }
}

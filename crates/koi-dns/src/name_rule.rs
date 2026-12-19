//! The name rule: names under the mesh suffix, and only those, go to Koi's
//! DNS through the operating system's own resolver, which keeps every other
//! name (plan row 0.7). One capability, one adapter per system:
//!
//! - Linux: systemd-resolved, through a link of Koi's own. The root step
//!   sets it, because Koi's own account cannot change links.
//! - Windows: one Name Resolution Policy Table rule, marked as Koi's by its
//!   comment. The service sets it.
//!
//! `set(None, ..)` removes what Koi set. The answer says what happened, for
//! status; an error says why nothing was set.

/// `suffix` with `dns` as its server, or none. Blocks for as long as the
/// system's tools take (on Windows at most [`WINDOWS_DEADLINE`]).
pub fn set(suffix: Option<&str>, dns: &str) -> Result<String, String> {
    imp(suffix, dns)
}

#[cfg(not(any(unix, windows)))]
fn imp(_suffix: Option<&str>, _dns: &str) -> Result<String, String> {
    Ok("none: this system has no name rule".into())
}

/// Linux: systemd-resolved sends names under the suffix to Koi's DNS
/// through a link of Koi's own (a veth pair: a dummy link was refused in
/// the trial). A host without systemd-resolved gets no rule.
#[cfg(unix)]
fn imp(suffix: Option<&str>, dns: &str) -> Result<String, String> {
    use std::path::Path;
    use std::process::Command;
    const LINK: &str = "koi0";
    const NAME_RULE_ADDRESS: &str = "169.254.53.53";
    let run = |program: &str, args: &[&str]| -> Result<(), String> {
        match Command::new(program).args(args).output() {
            Ok(o) if o.status.success() => Ok(()),
            Ok(o) => Err(format!(
                "{program} {}: {}",
                args.join(" "),
                String::from_utf8_lossy(&o.stderr).trim()
            )),
            Err(e) => Err(format!("{program}: {e}")),
        }
    };
    let exists = Path::new("/sys/class/net").join(LINK).exists();
    let Some(suffix) = suffix else {
        return match exists.then(|| run("ip", &["link", "del", LINK])) {
            Some(Err(e)) => Err(e),
            Some(Ok(())) => Ok("removed".into()),
            None => Ok("none".into()),
        };
    };
    // The suffix comes from a verified roster, whose format allows only
    // DNS labels; checked again because it becomes an argument.
    if suffix.is_empty()
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return Err("refused: not a DNS suffix".into());
    }
    let steps = || -> Result<(), String> {
        if !exists {
            run(
                "ip",
                &["link", "add", LINK, "type", "veth", "peer", "name", "koi0p"],
            )?;
        }
        run("ip", &["link", "set", LINK, "up"])?;
        run("ip", &["link", "set", "koi0p", "up"])?;
        // resolved gives a link a DNS scope only once it has an address of
        // global scope (the trial for row 0.7 found the same): one IPv4
        // link-local address, alone, with no route beyond itself.
        let has = Command::new("ip")
            .args(["-4", "addr", "show", "dev", LINK])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains(NAME_RULE_ADDRESS))
            .unwrap_or(false);
        if !has {
            run(
                "ip",
                &[
                    "addr",
                    "add",
                    &format!("{NAME_RULE_ADDRESS}/32"),
                    "dev",
                    LINK,
                    "noprefixroute",
                ],
            )?;
        }
        run("resolvectl", &["llmnr", LINK, "no"])?;
        run("resolvectl", &["mdns", LINK, "no"])?;
        run("resolvectl", &["dns", LINK, dns])?;
        run("resolvectl", &["domain", LINK, &format!("~{suffix}")])?;
        run("resolvectl", &["default-route", LINK, "false"])?;
        Ok(())
    };
    steps().map(|()| format!("~{suffix} -> {dns}"))
}

/// The comment that marks the NRPT rule as Koi's.
#[cfg(windows)]
const WINDOWS_COMMENT: &str = "Koi Certmesh name rule";

/// How long PowerShell may take to read or change the rule.
pub const WINDOWS_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);

/// Windows: one NRPT rule for `.suffix` naming `dns` (NRPT asks port 53).
/// An unchanged rule is kept, so restarts change nothing.
#[cfg(windows)]
fn imp(suffix: Option<&str>, dns: &str) -> Result<String, String> {
    use std::io::Read as _;
    use std::os::windows::process::CommandExt as _;
    use std::process::{Command, Stdio};
    use std::time::Instant;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    // Both become part of a script: an address, and DNS labels only.
    if dns.parse::<std::net::IpAddr>().is_err() {
        return Err("refused: not an address".into());
    }
    let mine =
        format!("$mine = @(Get-DnsClientNrptRule | Where-Object Comment -eq '{WINDOWS_COMMENT}')");
    let drop = "$mine | ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force }";
    let script = match suffix {
        Some(s) if !plain(s) => return Err("refused: not a DNS suffix".into()),
        Some(s) => format!(
            "{mine}; if ($mine.Count -eq 1 -and (@($mine[0].Namespace) -join ',') -eq '.{s}' -and \
             (@($mine[0].NameServers) -join ',') -eq '{dns}') {{ 'kept'; exit 0 }}; {drop}; \
             Add-DnsClientNrptRule -Namespace '.{s}' -NameServers '{dns}' -Comment '{WINDOWS_COMMENT}'; \
             Clear-DnsClientCache; 'set'"
        ),
        None => format!(
            "{mine}; if ($mine.Count -eq 0) {{ 'none'; exit 0 }}; {drop}; Clear-DnsClientCache; 'removed'"
        ),
    };
    // By its full path: the Local System step runs this, and a folder on
    // the search path may be one another account can write.
    let powershell = std::env::var_os("SystemRoot")
        .map(|root| {
            std::path::PathBuf::from(root).join(r"System32\WindowsPowerShell\v1.0\powershell.exe")
        })
        .unwrap_or_else(|| r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".into());
    let mut child = Command::new(powershell)
        .args(["-NoProfile", "-NonInteractive", "-Command"])
        .arg(format!("$ErrorActionPreference = 'Stop'; {script}"))
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("powershell: {e}"))?;
    let deadline = Instant::now() + WINDOWS_DEADLINE;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(100))
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "the name rule: PowerShell did not answer in {} s",
                    WINDOWS_DEADLINE.as_secs()
                ));
            }
            Err(e) => return Err(format!("powershell: {e}")),
        }
    };
    let mut out = String::new();
    let mut err = String::new();
    if let Some(mut o) = child.stdout.take() {
        let _ = o.read_to_string(&mut out);
    }
    if let Some(mut e) = child.stderr.take() {
        let _ = e.read_to_string(&mut err);
    }
    let said = out
        .lines()
        .map(str::trim)
        .rfind(|l| !l.is_empty())
        .unwrap_or("");
    match (status.success(), said, suffix) {
        (true, "kept" | "set", Some(s)) => Ok(format!(".{s} -> {dns}")),
        (true, "none" | "removed", None) => Ok(said.into()),
        _ => Err(format!(
            "the name rule: {}",
            err.lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .unwrap_or(said)
        )),
    }
}

/// DNS labels only: the suffix comes from a verified roster, whose format
/// allows nothing else, and is checked again because it becomes an argument.
#[cfg(windows)]
fn plain(suffix: &str) -> bool {
    !suffix.is_empty()
        && !suffix.starts_with('.')
        && suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
}

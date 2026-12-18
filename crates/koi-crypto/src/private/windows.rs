//! Windows. Sealing is DPAPI for Koi's account, with an entropy label,
//! through Windows PowerShell's `ProtectedData`. Private storage is an
//! access list naming Local System, Administrators and Koi's account, read
//! back as SDDL. System tools are run by their full paths under the
//! Windows folder, never by name, since Windows looks in the program's own
//! folder first.

use std::{
    io::{self, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use base64::{engine::general_purpose::STANDARD, Engine};
use zeroize::Zeroizing;

use super::sddl::admits_only;

pub const SEAL_STORE: &str = "Windows (DPAPI) for Koi's account";

fn system_tool(relative: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    Path::new(&root).join(relative)
}

/// The SID of the account this process runs as, from `whoami`, which
/// prints it the same way in every language.
fn own_sid() -> io::Result<String> {
    let out = Command::new(system_tool(r"System32\whoami.exe"))
        .args(["/user", "/fo", "csv", "/nh"])
        .output()?;
    let text = String::from_utf8_lossy(&out.stdout);
    text.trim()
        .rsplit(',')
        .next()
        .map(|s| s.trim_matches('"').to_owned())
        .filter(|s| s.starts_with("S-1-"))
        .ok_or_else(|| io::Error::other("Cannot read this account's SID"))
}

fn powershell(script: &str) -> Command {
    let mut c = Command::new(system_tool(
        r"System32\WindowsPowerShell\v1.0\powershell.exe",
    ));
    c.args(["-NoProfile", "-NonInteractive", "-Command", script]);
    c
}

/// Runs `command` with `input` on its standard input; its standard output.
fn piped(mut command: Command, input: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut child = command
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
        return Err(io::Error::other("The operating system refused"));
    }
    Ok(Zeroizing::new(out.stdout))
}

// ------------------------------------------------------------ sealing

const PROTECT: &str = "$ErrorActionPreference='Stop'; Add-Type -AssemblyName System.Security; \
    $i=[Convert]::FromBase64String([Console]::In.ReadToEnd().Trim()); \
    $o=[Security.Cryptography.ProtectedData]::Protect($i,[Text.Encoding]::UTF8.GetBytes('koi-certmesh-operator-key-v1'),'CurrentUser'); \
    [Console]::Out.Write([Convert]::ToBase64String($o))";

const UNPROTECT: &str = "$ErrorActionPreference='Stop'; Add-Type -AssemblyName System.Security; \
    $i=[Convert]::FromBase64String([Console]::In.ReadToEnd().Trim()); \
    $o=[Security.Cryptography.ProtectedData]::Unprotect($i,[Text.Encoding]::UTF8.GetBytes('koi-certmesh-operator-key-v1'),'CurrentUser'); \
    [Console]::Out.Write([Convert]::ToBase64String($o))";

pub fn seal(plain: &[u8]) -> io::Result<Vec<u8>> {
    let input = Zeroizing::new(STANDARD.encode(plain));
    let out = piped(powershell(PROTECT), input.as_bytes())
        .map_err(|_| io::Error::other("The operating system's key store refused"))?;
    STANDARD.decode(out.trim_ascii()).map_err(io::Error::other)
}

pub fn unseal(sealed: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    let out = piped(powershell(UNPROTECT), STANDARD.encode(sealed).as_bytes())
        .map_err(|_| io::Error::other("The operating system's key store refused"))?;
    STANDARD
        .decode(out.trim_ascii())
        .map(Zeroizing::new)
        .map_err(io::Error::other)
}

// ------------------------------------------------------------ private storage

/// The SDDL of each path, read in one child process. Paths cross a pipe.
fn sddl(paths: &[&Path]) -> io::Result<Vec<String>> {
    let mut list = String::new();
    for p in paths {
        list.push_str(&p.to_string_lossy());
        list.push('\n');
    }
    let out = piped(
        powershell(
            "$ErrorActionPreference='Stop'; \
             foreach ($p in [Console]::In.ReadToEnd().Split([char]10)) { \
             if ($p) { [Console]::Out.WriteLine((Get-Acl -LiteralPath $p).Sddl) } }",
        ),
        list.as_bytes(),
    )
    .map_err(|_| io::Error::other("Cannot read the access list"))?;
    let lines: Vec<String> = String::from_utf8_lossy(&out)
        .lines()
        .map(str::to_owned)
        .collect();
    if lines.len() != paths.len() {
        return Err(io::Error::other("Cannot read the access list"));
    }
    Ok(lines)
}

fn icacls(folder: &Path, args: &[&str]) -> io::Result<bool> {
    Ok(Command::new(system_tool(r"System32\icacls.exe"))
        .arg(folder)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?
        .success())
}

fn restrict(folder: &Path, me: &str) -> io::Result<()> {
    if !icacls(folder, &["/setowner", &format!("*{me}")])? {
        return Err(io::Error::other("Cannot set the folder's owner"));
    }
    let mine = format!("*{me}:(OI)(CI)F");
    let grants = [
        "/inheritance:r",
        "/grant:r",
        "*S-1-5-18:(OI)(CI)F",
        "*S-1-5-32-544:(OI)(CI)F",
        &mine,
    ];
    if !icacls(folder, &grants)? {
        return Err(io::Error::other("Cannot protect the folder"));
    }
    Ok(())
}

fn check(paths: &[&Path], me: &str, folder: bool) -> io::Result<()> {
    for (p, s) in paths.iter().zip(sddl(paths)?) {
        admits_only(&s, me, folder).map_err(|why| {
            io::Error::other(format!(
                "{} is not private to Koi's account: {why}",
                p.display()
            ))
        })?;
    }
    Ok(())
}

/// A new folder is built under a temporary name, given its owner and list,
/// read back, and only then moved to its name, so it never exists at that
/// name with another list. An existing folder gets the same owner and list
/// and is read back.
pub fn private_folder(folder: &Path) -> io::Result<()> {
    let me = own_sid()?;
    if !folder.exists() {
        let parent = folder
            .parent()
            .ok_or_else(|| io::Error::other("A private folder needs a parent"))?;
        std::fs::create_dir_all(parent)?;
        let building = parent.join(format!(
            ".{}.new",
            folder.file_name().unwrap_or_default().to_string_lossy()
        ));
        let _ = std::fs::remove_dir_all(&building);
        std::fs::create_dir(&building)?;
        restrict(&building, &me)?;
        check(&[&building], &me, true)?;
        std::fs::rename(&building, folder)?;
    } else {
        restrict(folder, &me)?;
    }
    check(&[folder], &me, true)
}

pub fn private_state_folder(folder: &Path) -> io::Result<()> {
    private_folder(folder)
}

pub fn check_private(paths: &[&Path]) -> io::Result<()> {
    check(paths, &own_sid()?, false)
}

#[cfg(test)]
mod tests {
    /// Run on this computer, on a throwaway folder: an entry already on the
    /// folder before Koi protects it stops the daemon.
    #[test]
    fn a_folder_with_another_entry_is_refused_and_a_new_one_passes() {
        let scratch = tempfile::tempdir().unwrap();
        let fresh = scratch.path().join("fresh");
        super::private_folder(&fresh).unwrap();
        super::private_folder(&fresh).unwrap();
        let file = fresh.join("key");
        crate::private::write_private(&file, b"TEST").unwrap();
        // Everyone given read on the folder: refused at the next start.
        assert!(super::icacls(&fresh, &["/grant", "*S-1-1-0:(OI)(CI)R"]).unwrap());
        let refused = super::private_folder(&fresh).unwrap_err().to_string();
        assert!(
            refused.contains("S-1-1-0") || refused.contains("WD"),
            "{refused}"
        );
    }
}

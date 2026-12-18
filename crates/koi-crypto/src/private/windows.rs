//! Windows. Sealing is DPAPI (`CryptProtectData`) for the account this
//! process runs as, with an entropy label. Private storage is a protected
//! access list, set and read in this process: the owner is this account's
//! SID, and the only entries are this account and Local System. Reading
//! accepts Administrators as well, as the trial did.
//!
//! Every call into Windows is here, each in one `unsafe` block with the
//! reason it is sound beside it. Nothing here starts a process.

use std::{
    ffi::{c_void, OsStr},
    io,
    os::windows::ffi::OsStrExt,
    path::Path,
    ptr,
    sync::OnceLock,
};

use windows_sys::Win32::{
    Foundation::{CloseHandle, LocalFree, ERROR_SUCCESS, HANDLE},
    Security::{
        Authorization::{
            ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
            ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW,
            SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
        },
        Cryptography::{
            CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        },
        GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, GetTokenInformation, TokenUser, ACL,
        DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID, TOKEN_QUERY, TOKEN_USER,
    },
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};
use zeroize::{Zeroize, Zeroizing};

use super::sddl::admits_only;

pub const SEAL_STORE: &str = "Windows (DPAPI) for Koi's account";

/// DPAPI's optional entropy: a sealed blob opens only with the same label.
const LABEL: &[u8] = b"koi-certmesh-operator-key-v1";

// ------------------------------------------------------------ owned memory

/// Memory Windows allocated with `LocalAlloc` and handed to us; freed with
/// `LocalFree` when dropped.
struct Local(*mut c_void);

impl Drop for Local {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the pointer came from a Windows call documented to
            // allocate it with LocalAlloc, it is owned only by this value,
            // and it is freed exactly once, here.
            unsafe { LocalFree(self.0) };
        }
    }
}

/// A process token, closed when dropped.
struct Token(HANDLE);

impl Drop for Token {
    fn drop(&mut self) {
        // SAFETY: the handle came from a successful OpenProcessToken, is
        // owned only by this value and is closed exactly once, here.
        unsafe { CloseHandle(self.0) };
    }
}

/// `path` as a null-terminated UTF-16 string. A path with a NUL in it names
/// nothing on Windows and is refused rather than cut short.
fn wide(path: &OsStr) -> io::Result<Vec<u16>> {
    let mut w: Vec<u16> = path.encode_wide().collect();
    if w.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a path with a NUL in it",
        ));
    }
    w.push(0);
    Ok(w)
}

/// Reads a null-terminated UTF-16 string that Windows allocated.
///
/// # Safety
/// `p` must point to a readable, null-terminated UTF-16 string that stays
/// alive for the duration of the call.
unsafe fn from_wide(p: *const u16) -> String {
    let mut len = 0;
    // SAFETY: the caller promises a readable string ending in 0; reading
    // stops at that 0.
    while unsafe { *p.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: the `len` elements before the terminator were just read.
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, len) })
}

fn last_error(what: &str) -> io::Error {
    let e = io::Error::last_os_error();
    io::Error::new(e.kind(), format!("{what}: {e}"))
}

fn win32(what: &str, code: u32) -> io::Result<()> {
    if code == ERROR_SUCCESS {
        return Ok(());
    }
    let e = io::Error::from_raw_os_error(code as i32);
    Err(io::Error::new(e.kind(), format!("{what}: {e}")))
}

// ------------------------------------------------------------ the account

/// The SID of the account this process runs as, from its own token. It does
/// not change while the process runs, so it is read once.
fn own_sid() -> io::Result<&'static str> {
    static SID: OnceLock<String> = OnceLock::new();
    if let Some(sid) = SID.get() {
        return Ok(sid);
    }
    let mut handle: HANDLE = ptr::null_mut();
    // SAFETY: GetCurrentProcess returns a pseudo-handle that needs no
    // closing; `handle` is a valid place for the token handle.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) } == 0 {
        return Err(last_error("Cannot open this process's token"));
    }
    let token = Token(handle);
    // TOKEN_USER and the SID after it; u64s keep the buffer aligned for it.
    let mut buf = vec![0u64; 64];
    let mut needed = 0u32;
    // SAFETY: `buf` is writable for the length given, which is its size in
    // bytes; `needed` is a valid out-parameter.
    let ok = unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            buf.as_mut_ptr().cast(),
            (buf.len() * 8) as u32,
            &mut needed,
        )
    };
    if ok == 0 {
        return Err(last_error("Cannot read this account's SID"));
    }
    // SAFETY: on success the buffer begins with a TOKEN_USER whose SID
    // pointer points inside the same buffer, which outlives this read, and
    // the u64 buffer satisfies TOKEN_USER's alignment.
    let user_sid: PSID = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let mut text: *mut u16 = ptr::null_mut();
    // SAFETY: `user_sid` is the valid SID above; `text` receives a string
    // Windows allocates, which `Local` frees. It is read before it is freed.
    let sid = unsafe {
        if ConvertSidToStringSidW(user_sid, &mut text) == 0 {
            return Err(last_error("Cannot write this account's SID"));
        }
        let _free = Local(text.cast());
        from_wide(text)
    };
    Ok(SID.get_or_init(|| sid))
}

// ------------------------------------------------------------ sealing

fn blob(bytes: &[u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB {
        cbData: bytes.len() as u32,
        // DPAPI only reads its input blobs.
        pbData: bytes.as_ptr().cast_mut(),
    }
}

fn refused() -> io::Error {
    io::Error::other("The operating system's key store refused")
}

pub fn seal(plain: &[u8]) -> io::Result<Vec<u8>> {
    let input = blob(plain);
    let entropy = blob(LABEL);
    let mut out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };
    // SAFETY: the input and entropy blobs point to live slices of the stated
    // lengths, which DPAPI reads and does not write; the description, the
    // reserved and prompt pointers may be null; on success `out` holds a
    // non-null LocalAlloc'd buffer of `cbData` bytes (checked before the slice
    // is made), copied and then freed by `Local`.
    unsafe {
        if CryptProtectData(
            &input,
            ptr::null(),
            &entropy,
            ptr::null(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        ) == 0
            || out.pbData.is_null()
        {
            return Err(refused());
        }
        let _free = Local(out.pbData.cast());
        Ok(std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec())
    }
}

pub fn unseal(sealed: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    let input = blob(sealed);
    let entropy = blob(LABEL);
    let mut out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };
    // SAFETY: as in `seal`. The plaintext Windows returns is copied into
    // zeroizing memory, then wiped in place before `Local` frees it; the
    // mutable slice is the only reference to that buffer while it lives.
    unsafe {
        if CryptUnprotectData(
            &input,
            ptr::null_mut(),
            &entropy,
            ptr::null(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        ) == 0
            || out.pbData.is_null()
        {
            return Err(refused());
        }
        let _free = Local(out.pbData.cast());
        let plain = std::slice::from_raw_parts_mut(out.pbData, out.cbData as usize);
        let copy = Zeroizing::new(plain.to_vec());
        plain.zeroize();
        Ok(copy)
    }
}

// ------------------------------------------------------------ private storage

/// The protected access list a private file or folder gets: owned by `me`,
/// full control for `me` and Local System, nothing inherited. A folder's
/// entries pass to what is made inside it.
fn access(me: &str, folder: bool, extra: &[&str]) -> String {
    let inherit = if folder { "OICI" } else { "" };
    let mut sddl = format!("O:{me}D:P(A;{inherit};FA;;;SY)(A;{inherit};FA;;;{me})");
    for sid in extra {
        sddl.push_str(&format!("(A;{inherit};FA;;;{sid})"));
    }
    sddl
}

/// Sets the owner and the protected access list described by `sddl` on
/// `path`, replacing its list and what its children inherited.
fn set_access(path: &Path, sddl: &str) -> io::Result<()> {
    let name = wide(path.as_os_str())?;
    let text = wide(OsStr::new(sddl))?;
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `text` is a null-terminated UTF-16 string; on success `sd` is a
    // LocalAlloc'd self-relative descriptor that `Local` frees after its
    // owner and list, which point inside it, have been used.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            text.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            ptr::null_mut(),
        ) == 0
        {
            return Err(last_error("Cannot build the access list"));
        }
        let _free = Local(sd);
        let mut owner: PSID = ptr::null_mut();
        let mut dacl: *mut ACL = ptr::null_mut();
        let (mut defaulted, mut present) = (0, 0);
        if GetSecurityDescriptorOwner(sd, &mut owner, &mut defaulted) == 0
            || GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) == 0
            || owner.is_null()
            || present == 0
            || dacl.is_null()
        {
            return Err(io::Error::other("Cannot build the access list"));
        }
        win32(
            "Cannot protect the file",
            SetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION
                    | DACL_SECURITY_INFORMATION
                    | PROTECTED_DACL_SECURITY_INFORMATION,
                owner,
                ptr::null_mut(),
                dacl,
                ptr::null(),
            ),
        )
    }
}

/// The owner and access list of `path`, in SDDL.
fn read_access(path: &Path) -> io::Result<String> {
    let name = wide(path.as_os_str())?;
    let info = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    let mut text: *mut u16 = ptr::null_mut();
    // SAFETY: `name` is a null-terminated UTF-16 path; the owner, group and
    // list out-pointers may be null since only the whole descriptor is
    // wanted; `sd` and then `text` are LocalAlloc'd by Windows and freed by
    // `Local` after `text` has been read.
    unsafe {
        win32(
            "Cannot read the access list",
            GetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                info,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut sd,
            ),
        )?;
        let _sd = Local(sd);
        if ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            SDDL_REVISION_1,
            info,
            &mut text,
            ptr::null_mut(),
        ) == 0
        {
            return Err(last_error("Cannot read the access list"));
        }
        let _text = Local(text.cast());
        Ok(from_wide(text))
    }
}

fn check(paths: &[&Path], me: &str, folder: bool) -> io::Result<()> {
    for p in paths {
        admits_only(&read_access(p)?, me, folder).map_err(|why| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} is not private to Koi's account: {why}", p.display()),
            )
        })?;
    }
    Ok(())
}

/// Refuses a link or junction at `path`: setting an access list there
/// would change what it points to.
fn refuse_link(path: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is a link", path.display()),
        )),
        _ => Ok(()),
    }
}

/// Gives a file just made, before any secret is written to it, the private
/// access list. Used for every private file's staging copy.
pub(crate) fn restrict_file(path: &Path) -> io::Result<()> {
    refuse_link(path)?;
    set_access(path, &access(own_sid()?, false, &[]))
}

/// A new folder is built under a temporary name, given its owner and list,
/// read back, and only then moved to its name, so it never exists at that
/// name with another list. An existing folder gets the same owner and list
/// and is read back.
pub fn private_folder(folder: &Path) -> io::Result<()> {
    let me = own_sid()?;
    refuse_link(folder)?;
    let list = access(me, true, &[]);
    if std::fs::symlink_metadata(folder).is_err() {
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
        set_access(&building, &list)?;
        check(&[&building], me, true)?;
        std::fs::rename(&building, folder)?;
    } else {
        set_access(folder, &list)?;
    }
    check(&[folder], me, true)
}

pub fn private_state_folder(folder: &Path) -> io::Result<()> {
    private_folder(folder)
}

pub fn check_private(paths: &[&Path]) -> io::Result<()> {
    check(paths, own_sid()?, false)
}

#[cfg(test)]
mod tests {
    /// Review finding 6: a file whose access list also admits another
    /// account is refused. The list is set in this process, on a throwaway
    /// file, as an attacker with write access to it could.
    #[test]
    fn a_file_that_admits_another_account_is_refused() {
        let scratch = tempfile::tempdir().unwrap();
        let file = scratch.path().join("key");
        crate::private::write_private(&file, b"TEST").unwrap();
        let me = super::own_sid().unwrap();
        // Everyone (S-1-1-0), which SDDL writes as WD.
        super::set_access(&file, &super::access(me, false, &["S-1-1-0"])).unwrap();
        let refused = super::check_private(&[&file]).unwrap_err().to_string();
        assert!(refused.contains("WD"), "{refused}");
    }
}

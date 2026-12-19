//! Windows. Sealing is DPAPI (`CryptProtectData`) for the account this
//! process runs as, with an entropy label. Private storage is a protected
//! access list, built entry by entry (`InitializeAcl`,
//! `AddAccessAllowedAceEx`) and set and read in this process through a
//! handle: the owner is this account's SID, and the only entries are this
//! account and Local System. Reading accepts Administrators as well, as the
//! trial did, and compares every SID with `EqualSid`; no SDDL is written or
//! read.
//!
//! Every call into Windows is here, each in one `unsafe` block with the
//! reason it is sound beside it. Nothing here starts a process.

use std::{
    ffi::{c_void, OsStr},
    io,
    os::windows::{ffi::OsStrExt, io::FromRawHandle},
    path::Path,
    ptr,
    sync::OnceLock,
};

#[cfg(test)]
use windows_sys::Win32::Security::{
    Authorization::SetNamedSecurityInfoW, GetWindowsAccountDomainSid, WinAccountAdministratorSid,
    WinLocalServiceSid, WinWorldSid,
};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, LocalFree, ERROR_SUCCESS, GENERIC_READ, GENERIC_WRITE, HANDLE,
        INVALID_HANDLE_VALUE,
    },
    Security::{
        AclSizeInformation, AddAccessAllowedAceEx,
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSidToSidW, GetSecurityInfo, SetSecurityInfo,
            SE_FILE_OBJECT,
        },
        CopySid, CreateWellKnownSid,
        Cryptography::{
            CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        },
        EqualSid, GetAce, GetAclInformation, GetLengthSid, GetSecurityDescriptorControl,
        GetTokenInformation, InitializeAcl, InitializeSecurityDescriptor, LookupAccountSidW,
        SetSecurityDescriptorControl, SetSecurityDescriptorDacl, SetSecurityDescriptorOwner,
        TokenElevation, TokenUser, WinBuiltinAdministratorsSid, WinLocalSystemSid,
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_REVISION, ACL_SIZE_INFORMATION,
        CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, OBJECT_INHERIT_ACE,
        OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        PSID, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, SECURITY_MAX_SID_SIZE, SE_DACL_PROTECTED,
        TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER, WELL_KNOWN_SID_TYPE,
    },
    Storage::FileSystem::{
        CreateFileW, FileAttributeTagInfo, GetFileInformationByHandleEx, CREATE_NEW,
        FILE_ALL_ACCESS, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        OPEN_EXISTING, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
    },
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};
use zeroize::{Zeroize, Zeroizing};

pub const SEAL_STORE: &str = "Windows (DPAPI) for Koi's account";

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
    let sid = with_own_sid(|user_sid| {
        let mut text: *mut u16 = ptr::null_mut();
        // SAFETY: `user_sid` is a valid SID for the call; `text` receives a
        // string Windows allocates, which `Local` frees. It is read before it
        // is freed.
        unsafe {
            if ConvertSidToStringSidW(user_sid, &mut text) == 0 {
                return Err(last_error("Cannot write this account's SID"));
            }
            let _free = Local(text.cast());
            Ok(from_wide(text))
        }
    })?;
    Ok(SID.get_or_init(|| sid))
}

/// Calls `f` with this process's account SID, read from its token. The SID
/// is valid only during the call.
fn with_own_sid<R>(f: impl FnOnce(PSID) -> io::Result<R>) -> io::Result<R> {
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
    // pointer points inside the same buffer, which outlives `f`, and the u64
    // buffer satisfies TOKEN_USER's alignment.
    let user_sid: PSID = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    f(user_sid)
}

/// `DOMAIN\name (SID)`, or the SID alone when the name cannot be looked up.
/// A virtual service account reads `NT SERVICE\koi`.
pub fn account() -> String {
    let (name, sid) = process_account();
    if name.is_empty() {
        sid
    } else {
        format!("{name} ({sid})")
    }
}

/// `(DOMAIN\name, SID)`; the name is empty when it cannot be looked up.
pub fn process_account() -> (String, String) {
    let sid = own_sid().map(str::to_owned).unwrap_or_default();
    let name = with_own_sid(|user_sid| {
        let mut name = vec![0u16; 256];
        let mut domain = vec![0u16; 256];
        let (mut n, mut d) = (name.len() as u32, domain.len() as u32);
        let mut kind = 0;
        // SAFETY: the buffers are writable for the lengths given, in UTF-16
        // units; `user_sid` is valid for the call; a null system name means
        // this computer.
        let ok = unsafe {
            LookupAccountSidW(
                ptr::null(),
                user_sid,
                name.as_mut_ptr(),
                &mut n,
                domain.as_mut_ptr(),
                &mut d,
                &mut kind,
            )
        };
        if ok == 0 {
            return Err(last_error("Cannot look the account up"));
        }
        let name = String::from_utf16_lossy(&name[..n as usize]);
        let domain = String::from_utf16_lossy(&domain[..d as usize]);
        Ok(if domain.is_empty() {
            name
        } else {
            format!("{domain}\\{name}")
        })
    });
    (name.unwrap_or_default(), sid)
}

// ------------------------------------------------------------ local endpoint

/// In an authority folder inside the state folder.
pub fn authority_socket(state: &Path, _runtime: &Path) -> std::path::PathBuf {
    state.join("authority").join("authority.sock")
}

/// The socket's folder admits only Local System, Koi's account and elevated
/// administrators.
pub fn endpoint_folder(path: &Path) -> io::Result<()> {
    let folder = path
        .parent()
        .ok_or_else(|| io::Error::other("A local endpoint needs a folder"))?;
    authority_folder(folder)
}

/// The folder already decides who may connect.
pub fn open_endpoint(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// No credentials are loaded for a Windows service.
pub fn loaded_credential(_label: &str) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    Ok(None)
}

pub struct LocalListener(socket2::Socket);

impl LocalListener {
    pub fn new(socket: socket2::Socket) -> Self {
        Self(socket)
    }

    pub fn socket(&self) -> &socket2::Socket {
        &self.0
    }

    /// The folder's access list is what refuses everyone else: Windows
    /// refuses the connect (WSAEACCES) to an account it does not admit, so
    /// whoever connected is local administration or Koi's account.
    pub fn peer(&self, _conn: &socket2::Socket) -> Option<super::Peer> {
        Some(super::Peer::Administrator)
    }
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

/// DPAPI's optional entropy is the label: a sealed blob opens only with the
/// same label.
pub fn seal(label: &str, plain: &[u8]) -> io::Result<Vec<u8>> {
    let input = blob(plain);
    let entropy = blob(label.as_bytes());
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

pub fn unseal(label: &str, sealed: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    let input = blob(sealed);
    let entropy = blob(label.as_bytes());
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

// ------------------------------------------------------------ SIDs

/// A SID this process owns, kept in `u32`s so it is aligned as a SID must
/// be. Owners and entries are compared with `EqualSid`, never by text: a
/// SID has more than one written form (the built-in Administrator is `LA` in
/// SDDL and `S-1-5-21-…-500` elsewhere), and only the SID is the account.
struct Sid(Vec<u32>);

impl Sid {
    fn psid(&self) -> PSID {
        self.0.as_ptr().cast_mut().cast()
    }

    /// Copies the SID at `p`.
    ///
    /// # Safety
    /// `p` must point to a valid SID for the duration of the call.
    unsafe fn copy(p: PSID) -> io::Result<Self> {
        // SAFETY: the caller promises a valid SID.
        let len = unsafe { GetLengthSid(p) };
        let mut buf = vec![0u32; (len as usize).div_ceil(4)];
        // SAFETY: `buf` is writable for at least `len` bytes; `p` is valid.
        if unsafe { CopySid(len, buf.as_mut_ptr().cast(), p) } == 0 {
            return Err(last_error("Cannot copy a SID"));
        }
        Ok(Self(buf))
    }

    /// A well-known SID, in `domain` where the kind needs one.
    fn well_known(kind: WELL_KNOWN_SID_TYPE, domain: Option<&Sid>) -> io::Result<Self> {
        let mut buf = vec![0u32; (SECURITY_MAX_SID_SIZE as usize).div_ceil(4)];
        let mut size = SECURITY_MAX_SID_SIZE;
        // SAFETY: `buf` is writable for `size` bytes; the domain is a valid
        // SID this process owns, or null where the kind needs none.
        let ok = unsafe {
            CreateWellKnownSid(
                kind,
                domain.map_or(ptr::null_mut(), Sid::psid),
                buf.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if ok == 0 {
            return Err(last_error("Cannot make a well-known SID"));
        }
        Ok(Self(buf))
    }

    /// Whether the SID at `other` is this one.
    ///
    /// # Safety
    /// `other` must point to a valid SID for the duration of the call.
    unsafe fn is(&self, other: PSID) -> bool {
        // SAFETY: both are valid SIDs for the call.
        unsafe { EqualSid(self.psid(), other) != 0 }
    }
}

/// The SID at `p` written `S-1-…`, for messages only; nothing reads it back.
///
/// # Safety
/// `p` must point to a valid SID for the duration of the call.
unsafe fn sid_text(p: PSID) -> String {
    let mut text: *mut u16 = ptr::null_mut();
    // SAFETY: `p` is a valid SID; `text` is LocalAlloc'd by Windows, read,
    // then freed by `Local`.
    unsafe {
        if ConvertSidToStringSidW(p, &mut text) == 0 {
            return "an unreadable SID".into();
        }
        let _free = Local(text.cast());
        from_wide(text)
    }
}

/// This process's account, Local System and Administrators: the accounts a
/// private file or folder may name. Each is made once.
fn own() -> io::Result<&'static Sid> {
    static OWN: OnceLock<Sid> = OnceLock::new();
    if let Some(sid) = OWN.get() {
        return Ok(sid);
    }
    // SAFETY: the SID `with_own_sid` passes is valid during the call.
    let sid = with_own_sid(|p| unsafe { Sid::copy(p) })?;
    Ok(OWN.get_or_init(|| sid))
}

fn system() -> io::Result<&'static Sid> {
    static SYSTEM: OnceLock<Sid> = OnceLock::new();
    if let Some(sid) = SYSTEM.get() {
        return Ok(sid);
    }
    let sid = Sid::well_known(WinLocalSystemSid, None)?;
    Ok(SYSTEM.get_or_init(|| sid))
}

fn administrators() -> io::Result<&'static Sid> {
    static ADMINISTRATORS: OnceLock<Sid> = OnceLock::new();
    if let Some(sid) = ADMINISTRATORS.get() {
        return Ok(sid);
    }
    let sid = Sid::well_known(WinBuiltinAdministratorsSid, None)?;
    Ok(ADMINISTRATORS.get_or_init(|| sid))
}

/// Whether this process's token is elevated (`TokenElevation`). A token's
/// elevation does not change while the process runs, so it is read once.
fn elevated() -> io::Result<bool> {
    static ELEVATED: OnceLock<bool> = OnceLock::new();
    if let Some(e) = ELEVATED.get() {
        return Ok(*e);
    }
    let mut handle: HANDLE = ptr::null_mut();
    // SAFETY: GetCurrentProcess returns a pseudo-handle that needs no
    // closing; `handle` is a valid place for the token handle.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) } == 0 {
        return Err(last_error("Cannot open this process's token"));
    }
    let token = Token(handle);
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut needed = 0u32;
    // SAFETY: `elevation` is writable for the size given; `needed` is a
    // valid out-parameter.
    let ok = unsafe {
        GetTokenInformation(
            token.0,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut needed,
        )
    };
    if ok == 0 {
        return Err(last_error("Cannot read whether this process is elevated"));
    }
    Ok(*ELEVATED.get_or_init(|| elevation.TokenIsElevated != 0))
}

/// The account Koi's files and folders for local administration name,
/// besides Local System and Administrators, and the one the socket check
/// admits (review H2). A person's elevated token carries the same user SID
/// as that person's unelevated programs, which hold no Certmesh trust
/// (ADR-049). So for an elevated process running as a person this is
/// Administrators, never that SID. Local System and Koi's service account
/// run no one's unelevated programs and stay themselves, elevated or not.
fn identity_for(me: &'static Sid, elevated: bool) -> io::Result<&'static Sid> {
    // SAFETY: both SIDs are valid and owned by this process.
    let koi_s_own = unsafe { system()?.is(me.psid()) || koi_service()?.is(me.psid()) };
    if elevated && !koi_s_own {
        administrators()
    } else {
        Ok(me)
    }
}

fn local_identity() -> io::Result<&'static Sid> {
    identity_for(own()?, elevated()?)
}

/// Administrators, unless `me` is Administrators already.
fn administrators_besides(me: &Sid) -> io::Result<Vec<&'static Sid>> {
    let administrators = administrators()?;
    Ok(if ptr::eq(me, administrators) {
        Vec::new()
    } else {
        vec![administrators]
    })
}

/// Koi's service account, `NT SERVICE\koi`.
fn koi_service() -> io::Result<&'static Sid> {
    static KOI: OnceLock<Sid> = OnceLock::new();
    if let Some(sid) = KOI.get() {
        return Ok(sid);
    }
    let text = wide(OsStr::new(super::WINDOWS_KOI_SERVICE_SID))?;
    let mut p: PSID = ptr::null_mut();
    // SAFETY: `text` is a null-terminated UTF-16 string; on success `p` is
    // LocalAlloc'd by Windows, copied, then freed by `Local`.
    let sid = unsafe {
        if ConvertStringSidToSidW(text.as_ptr(), &mut p) == 0 {
            return Err(last_error("Cannot make Koi's service SID"));
        }
        let _free = Local(p);
        Sid::copy(p)?
    };
    Ok(KOI.get_or_init(|| sid))
}

// ------------------------------------------------------------ access lists

/// An access list this process built, in `u32`s for the alignment an ACL
/// needs.
struct Acl(Vec<u32>);

impl Acl {
    fn ptr(&self) -> *mut ACL {
        self.0.as_ptr().cast_mut().cast()
    }
}

/// An access-allowed entry is its 8-byte header and mask, then the SID.
const ACE_HEAD: usize = 8;
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;

/// The access list a private file or folder gets: full control for Local
/// System, `me` and each of `extra`, built entry by entry with
/// `InitializeAcl` and `AddAccessAllowedAceEx`. A folder's entries pass to
/// what is made inside it. It is applied protected, so nothing is inherited.
fn build_acl(me: &Sid, folder: bool, extra: &[&Sid]) -> io::Result<Acl> {
    let system = system()?;
    let mut sids: Vec<&Sid> = vec![system, me];
    sids.extend_from_slice(extra);
    let mut size = std::mem::size_of::<ACL>();
    for sid in &sids {
        // SAFETY: each SID is valid and owned by this process.
        size += ACE_HEAD + unsafe { GetLengthSid(sid.psid()) } as usize;
    }
    let mut buf = vec![0u32; size.div_ceil(4)];
    let len = (buf.len() * 4) as u32;
    // SAFETY: `buf` is writable for `len` bytes, a multiple of 4.
    if unsafe { InitializeAcl(buf.as_mut_ptr().cast(), len, ACL_REVISION) } == 0 {
        return Err(last_error("Cannot build the access list"));
    }
    let acl = Acl(buf);
    let inherit = if folder {
        OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
    } else {
        0
    };
    for sid in sids {
        // SAFETY: the list was initialised with room for every entry, and
        // the SID is valid.
        let ok = unsafe {
            AddAccessAllowedAceEx(
                acl.ptr(),
                ACL_REVISION,
                inherit,
                FILE_ALL_ACCESS,
                sid.psid(),
            )
        };
        if ok == 0 {
            return Err(last_error("Cannot build the access list"));
        }
    }
    Ok(acl)
}

/// Whether an owner and access list name only `me`, Local System and
/// Administrators: the owner, and the SID of every entry that grants
/// access, compared with `EqualSid`. A deny entry only takes access away.
/// An entry of any other kind is refused rather than guessed at. For a
/// folder, the list must not inherit from its parent.
///
/// # Safety
/// `owner` must be a valid SID, or null, and `dacl` a valid ACL, or null,
/// for the duration of the call.
unsafe fn admits_only(
    owner: PSID,
    dacl: *const ACL,
    protected: bool,
    me: &Sid,
    folder: bool,
    also: Option<&Sid>,
) -> Result<(), String> {
    let (system, administrators) = match (system(), administrators()) {
        (Ok(s), Ok(a)) => (s, a),
        _ => return Err("the system's SIDs could not be made".into()),
    };
    // SAFETY: `sid` is valid wherever this is called below.
    let allowed = |sid: PSID| unsafe {
        me.is(sid) || system.is(sid) || administrators.is(sid) || also.is_some_and(|a| a.is(sid))
    };
    if owner.is_null() {
        return Err("it has no owner".into());
    }
    if !allowed(owner) {
        // SAFETY: the caller promises a valid owner SID.
        return Err(format!("owned by {}", unsafe { sid_text(owner) }));
    }
    // A missing list admits everyone.
    if dacl.is_null() {
        return Err("it has no access list, which admits everyone".into());
    }
    if folder && !protected {
        return Err("the access list inherits from the parent folder".into());
    }
    let mut info = ACL_SIZE_INFORMATION {
        AceCount: 0,
        AclBytesInUse: 0,
        AclBytesFree: 0,
    };
    // SAFETY: `dacl` is a valid ACL; `info` is writable for its size.
    let ok = unsafe {
        GetAclInformation(
            dacl,
            (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
            std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    };
    if ok == 0 {
        return Err("its access list cannot be read".into());
    }
    for i in 0..info.AceCount {
        let mut ace: *mut c_void = ptr::null_mut();
        // SAFETY: `i` is below the list's entry count; on success `ace`
        // points inside the list, which outlives this loop.
        if unsafe { GetAce(dacl, i, &mut ace) } == 0 || ace.is_null() {
            return Err(format!("entry {i} cannot be read"));
        }
        // SAFETY: every entry starts with an ACE_HEADER.
        let kind = unsafe { (*ace.cast::<ACE_HEADER>()).AceType };
        match kind {
            ACCESS_DENIED_ACE_TYPE => {}
            ACCESS_ALLOWED_ACE_TYPE => {
                // SAFETY: an access-allowed entry is an ACCESS_ALLOWED_ACE,
                // whose SID begins at `SidStart` and lies inside the entry.
                let sid: PSID =
                    unsafe { ptr::addr_of_mut!((*ace.cast::<ACCESS_ALLOWED_ACE>()).SidStart) }
                        .cast();
                if !allowed(sid) {
                    // SAFETY: as above, a valid SID inside the list.
                    return Err(format!("an entry admits {}", unsafe { sid_text(sid) }));
                }
            }
            other => return Err(format!("an entry of kind {other} is not one Koi reads")),
        }
    }
    Ok(())
}

fn not_private(path: &Path, why: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("{} is not private to Koi's account: {why}", path.display()),
    )
}

/// Sets the owner `me` and the protected list `acl` on `path`, replacing
/// its list and what its children inherited. The tests set an attacker's
/// list with it.
#[cfg(test)]
fn set_access(path: &Path, me: &Sid, acl: &Acl) -> io::Result<()> {
    let name = wide(path.as_os_str())?;
    // SAFETY: `name` is a null-terminated UTF-16 path; the owner SID and the
    // list are valid and owned by this process for the call; the group and
    // system list are not set.
    win32("Cannot protect the file", unsafe {
        SetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION
                | DACL_SECURITY_INFORMATION
                | PROTECTED_DACL_SECURITY_INFORMATION,
            me.psid(),
            ptr::null_mut(),
            acl.ptr(),
            ptr::null(),
        )
    })
}

/// `SECURITY_DESCRIPTOR_REVISION`, Windows' documented value (its constant
/// sits behind a feature Koi does not otherwise need).
const SECURITY_DESCRIPTOR_REVISION: u32 = 1;

/// Creates `path` as a new file whose owner is this account and whose
/// protected access list names Local System, this account and each of
/// `extra`, set by the creation itself (review M4), so the file never has
/// another list. It is opened with no sharing, so no other handle to it can
/// be opened while Koi holds it. Anything at the name is refused, never
/// opened: a file as `AlreadyExists`, a folder or junction as
/// `PermissionDenied`.
fn create_new(path: &Path, me: &Sid, extra: &[&Sid]) -> io::Result<std::fs::File> {
    let acl = build_acl(me, false, extra)?;
    // SAFETY: a zeroed SECURITY_DESCRIPTOR is the plain struct
    // InitializeSecurityDescriptor expects to fill.
    let mut sd: SECURITY_DESCRIPTOR = unsafe { std::mem::zeroed() };
    let psd: PSECURITY_DESCRIPTOR = (&mut sd as *mut SECURITY_DESCRIPTOR).cast();
    // SAFETY: `psd` points at `sd`, which outlives every use below; the
    // owner SID and the list are valid and owned by this process until
    // CreateFileW returns, which copies them.
    let ok = unsafe {
        InitializeSecurityDescriptor(psd, SECURITY_DESCRIPTOR_REVISION) != 0
            && SetSecurityDescriptorOwner(psd, me.psid(), 0) != 0
            && SetSecurityDescriptorDacl(psd, 1, acl.ptr(), 0) != 0
            && SetSecurityDescriptorControl(psd, SE_DACL_PROTECTED, SE_DACL_PROTECTED) != 0
    };
    if !ok {
        return Err(last_error("Cannot build the private file's descriptor"));
    }
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: psd,
        bInheritHandle: 0,
    };
    let name = wide(path.as_os_str())?;
    // SAFETY: `name` is a null-terminated UTF-16 path and `sa` a valid
    // SECURITY_ATTRIBUTES whose descriptor is alive for the call.
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            &sa,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        // The system's own error, so a name in use reads as AlreadyExists.
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the handle came from a successful CreateFileW and is owned
    // only by the File, which closes it.
    Ok(unsafe { std::fs::File::from_raw_handle(handle) })
}

/// A new file private to this account and Local System, created so.
pub fn new_private_file(path: &Path) -> io::Result<std::fs::File> {
    create_new(path, own()?, &[])
}

/// A new file for local administration: this account, Local System and an
/// elevated administrator, created so. The account is the process token's,
/// by SID, never a name from the environment (review M6); an elevated
/// process's is Administrators (`identity_for`, review H2).
pub fn new_local_file(path: &Path) -> io::Result<std::fs::File> {
    let me = local_identity()?;
    create_new(path, me, &administrators_besides(me)?)
}

/// A new folder is built under a temporary name, given its owner and list,
/// read back, and only then moved to its name, so it never exists at that
/// name with another list. An existing folder gets the same owner and list
/// and is read back.
///
/// Each folder is opened once, without following a reparse point
/// (`FILE_FLAG_OPEN_REPARSE_POINT`), and everything after that goes through
/// the handle: a junction or link at the name is refused, so is a folder
/// that another account owns, and a name swapped after the check changes
/// nothing, since the owner and list are set on what was checked.
pub fn private_folder(folder: &Path) -> io::Result<()> {
    protected_folder(folder, false)
}

/// As [`private_folder`], also admitting Administrators. The entry applies
/// only to an elevated token, so an administrator's ordinary session is
/// refused as any other account is.
pub fn authority_folder(folder: &Path) -> io::Result<()> {
    protected_folder(folder, true)
}

fn protected_folder(folder: &Path, admins: bool) -> io::Result<()> {
    // A folder for local administration names `local_identity` (review H2).
    let me = if admins { local_identity()? } else { own()? };
    let extra = if admins {
        administrators_besides(me)?
    } else {
        Vec::new()
    };
    let acl = build_acl(me, true, &extra)?;
    if std::fs::symlink_metadata(folder).is_err() {
        let parent = folder
            .parent()
            .ok_or_else(|| io::Error::other("A private folder needs a parent"))?;
        std::fs::create_dir_all(parent)?;
        let building = parent.join(format!(
            ".{}.new",
            folder.file_name().unwrap_or_default().to_string_lossy()
        ));
        // A link at the building name is removed as a link; what it points
        // to is not entered.
        if let Ok(m) = std::fs::symlink_metadata(&building) {
            if m.file_type().is_symlink() || m.is_file() {
                std::fs::remove_file(&building).or_else(|_| std::fs::remove_dir(&building))?;
            } else {
                std::fs::remove_dir_all(&building)?;
            }
        }
        std::fs::create_dir(&building)?;
        Object::open(&building, true, true)?.protect(me, &acl)?;
        std::fs::rename(&building, folder)?;
    }
    Object::open(folder, true, true)?.protect(me, &acl)
}

/// A file or folder opened by handle, never through a reparse point at its
/// name.
struct Object<'a> {
    path: &'a Path,
    handle: HANDLE,
    folder: bool,
}

impl Drop for Object<'_> {
    fn drop(&mut self) {
        // SAFETY: the handle came from a successful CreateFileW, is owned
        // only by this value and is closed exactly once, here.
        unsafe { CloseHandle(self.handle) };
    }
}

/// An owner and access list read through a handle. `owner` and `dacl`
/// point inside the descriptor, which this value frees.
struct Descriptor {
    _sd: Local,
    owner: PSID,
    dacl: *mut ACL,
    protected: bool,
}

impl<'a> Object<'a> {
    /// Opens `path` to read its access list, and to change it when `write`.
    /// A link or junction is refused; so is a file where a folder is wanted
    /// and the reverse.
    fn open(path: &'a Path, write: bool, folder: bool) -> io::Result<Self> {
        Self::open_shared(
            path,
            write,
            folder,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        )
    }

    /// As [`Object::open`], letting others open it only as `share` allows.
    fn open_shared(path: &'a Path, write: bool, folder: bool, share: u32) -> io::Result<Self> {
        let name = wide(path.as_os_str())?;
        let rights = if write {
            READ_CONTROL | WRITE_DAC | WRITE_OWNER
        } else {
            READ_CONTROL
        };
        // SAFETY: `name` is a null-terminated UTF-16 path; the security
        // attributes and template may be null. The handle is checked before
        // it is used and owned by `Object` from here on.
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                rights,
                share,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(last_error(&format!("Cannot open {}", path.display())));
        }
        let object = Self {
            path,
            handle,
            folder,
        };
        let mut tag = FILE_ATTRIBUTE_TAG_INFO {
            FileAttributes: 0,
            ReparseTag: 0,
        };
        // SAFETY: `tag` is a writable FILE_ATTRIBUTE_TAG_INFO of the size
        // given, and the handle is open.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                object.handle,
                FileAttributeTagInfo,
                (&mut tag as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
                std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
            )
        };
        if ok == 0 {
            return Err(last_error("Cannot read the attributes"));
        }
        if tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} is a link or junction", path.display()),
            ));
        }
        let is_folder = tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0;
        if is_folder != folder {
            let what = if folder { "a folder" } else { "a file" };
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} is not {what}", path.display()),
            ));
        }
        Ok(object)
    }

    /// The owner and access list, read through the handle.
    fn read(&self) -> io::Result<Descriptor> {
        read_descriptor(self.handle)
    }

    /// Whether what was read admits only `me`, Local System and
    /// Administrators.
    fn check(&self, me: &Sid) -> io::Result<()> {
        let d = self.read()?;
        // SAFETY: the owner and list point inside the descriptor `d` holds.
        unsafe { admits_only(d.owner, d.dacl, d.protected, me, self.folder, None) }
            .map_err(|why| not_private(self.path, &why))
    }

    /// Refuses an owner other than this account, Local System or
    /// Administrators, then sets the owner and list and reads them back.
    fn protect(&self, me: &Sid, acl: &Acl) -> io::Result<()> {
        {
            let d = self.read()?;
            let (system, administrators) = (system()?, administrators()?);
            // SAFETY: the owner, when present, points inside `d`.
            let owned = !d.owner.is_null()
                && unsafe { me.is(d.owner) || system.is(d.owner) || administrators.is(d.owner) };
            if !owned {
                let who = if d.owner.is_null() {
                    "no one".to_string()
                } else {
                    // SAFETY: as above.
                    unsafe { sid_text(d.owner) }
                };
                return Err(not_private(self.path, &format!("owned by {who}")));
            }
        }
        // SAFETY: the handle is open with WRITE_DAC and WRITE_OWNER; the
        // owner SID and the list are valid and owned by this process.
        win32("Cannot protect the folder", unsafe {
            SetSecurityInfo(
                self.handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION
                    | DACL_SECURITY_INFORMATION
                    | PROTECTED_DACL_SECURITY_INFORMATION,
                me.psid(),
                ptr::null_mut(),
                acl.ptr(),
                ptr::null(),
            )
        })?;
        self.check(me)
    }
}

/// The owner and access list of what `handle` opened, read through it.
fn read_descriptor(handle: HANDLE) -> io::Result<Descriptor> {
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    let mut owner: PSID = ptr::null_mut();
    let mut dacl: *mut ACL = ptr::null_mut();
    // SAFETY: the handle is open with READ_CONTROL; the out-pointers are
    // valid; on success `sd` is LocalAlloc'd by Windows and `owner` and
    // `dacl` point inside it. `Descriptor` keeps it alive while they are
    // used and frees it once.
    unsafe {
        win32(
            "Cannot read the access list",
            GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                ptr::null_mut(),
                &mut dacl,
                ptr::null_mut(),
                &mut sd,
            ),
        )?;
        let sd = Local(sd);
        let (mut control, mut revision) = (0u16, 0u32);
        if GetSecurityDescriptorControl(sd.0, &mut control, &mut revision) == 0 {
            return Err(last_error("Cannot read the access list"));
        }
        Ok(Descriptor {
            _sd: sd,
            owner,
            dacl,
            protected: control & SE_DACL_PROTECTED != 0,
        })
    }
}

pub fn private_state_folder(folder: &Path) -> io::Result<()> {
    private_folder(folder)
}

/// Connects to the local endpoint at `path` only if the folder that holds
/// it could have been written by no account but this one, Local System,
/// Administrators and Koi's service account (review H2). For an elevated
/// command "this one" is Administrators (`identity_for`): its user SID is
/// also its unelevated programs', and one of them could own a folder that
/// `KOI_DATA_DIR`, set in the user's environment, points to. Only an account
/// that may add a file there can have bound the socket, so this names who
/// answers without reading the server's token, which an ordinary account
/// could not open.
///
/// The folder is opened by handle, never through a reparse point, and held
/// without sharing delete while the connection is made, so it cannot be
/// renamed and replaced between the check and the connect.
pub fn connect_checked(path: &Path) -> io::Result<socket2::Socket> {
    let folder = path
        .parent()
        .ok_or_else(|| io::Error::other("A local endpoint needs a folder"))?;
    let held = Object::open_shared(folder, false, true, FILE_SHARE_READ | FILE_SHARE_WRITE)?;
    let d = held.read()?;
    // SAFETY: the owner and list point inside the descriptor `d` holds.
    unsafe {
        admits_only(
            d.owner,
            d.dacl,
            d.protected,
            local_identity()?,
            true,
            Some(koi_service()?),
        )
    }
    .map_err(|why| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} is not Koi's: {why}. Nothing was sent to the socket in it",
                folder.display()
            ),
        )
    })?;
    let socket = super::connect_local(path)?;
    drop(held);
    Ok(socket)
}

/// Each path must be a file itself (not a link or junction), owned by this
/// account, Local System or Administrators, whose every entry admits only
/// them, read through its handle.
pub fn check_private(paths: &[&Path]) -> io::Result<()> {
    let me = own()?;
    for p in paths {
        Object::open(p, false, false)?.check(me)?;
    }
    Ok(())
}

// ------------------------------------------------------------ the system piece

// Row 0.10 on Windows, option B (the owner's ruling, 2026-12-18): Koi's
// service runs as `NT SERVICE\koi`, and a Local System step, the service
// `koi-system`, does the machine-wide work from a proof it verifies against
// a pin only Local System and Administrators may write. What follows keeps
// that line: the step's folder and files, what Koi's account may do to the
// step's service and its program, and Koi's data folder handed to Koi's
// account at install.

use windows_sys::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, GENERIC_ALL},
    Security::{
        GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, WinAuthenticatedUserSid,
        WinBuiltinUsersSid, WinConsoleLogonSid, WinInteractiveSid, WinLocalSid, WinServiceSid,
        WinThisOrganizationSid, WinWorldSid as WinEveryoneSid, INHERIT_ONLY_ACE,
    },
    Storage::FileSystem::{
        CreateDirectoryW, FileStandardInfo, DELETE, FILE_APPEND_DATA, FILE_DELETE_CHILD,
        FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_STANDARD_INFO, FILE_WRITE_ATTRIBUTES,
        FILE_WRITE_DATA, FILE_WRITE_EA,
    },
    System::Services::{
        QueryServiceObjectSecurity, SetServiceObjectSecurity, SC_HANDLE, SERVICE_ALL_ACCESS,
        SERVICE_QUERY_STATUS, SERVICE_START,
    },
};

/// The rights that change a file or folder, its list or its owner, or what
/// is in it.
const CHANGES: u32 = FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_WRITE_EA
    | FILE_WRITE_ATTRIBUTES
    | FILE_DELETE_CHILD
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER
    | GENERIC_WRITE
    | GENERIC_ALL;

/// What Koi's service account may do to the step's service: start it and
/// read whether it runs. Nothing else.
const KOI_MAY: u32 = SERVICE_START | SERVICE_QUERY_STATUS;

/// A SID written `S-1-â€¦`, made into one.
fn sid_from_text(text: &str) -> io::Result<Sid> {
    let text = wide(OsStr::new(text))?;
    let mut p: PSID = ptr::null_mut();
    // SAFETY: `text` is a null-terminated UTF-16 string; on success `p` is
    // LocalAlloc'd by Windows, copied, then freed by `Local`.
    unsafe {
        if ConvertStringSidToSidW(text.as_ptr(), &mut p) == 0 {
            return Err(last_error("Cannot make a SID"));
        }
        let _free = Local(p);
        Sid::copy(p)
    }
}

/// The SIDs a token of Koi's service account holds: its own and the groups
/// Windows gives a service's token. An entry for any of them applies to
/// Koi's account. Listed generously: one too many can only make a check
/// refuse more.
fn koi_service_token() -> io::Result<&'static [Sid]> {
    static TOKEN: OnceLock<Vec<Sid>> = OnceLock::new();
    if let Some(t) = TOKEN.get() {
        return Ok(t);
    }
    let mut sids = vec![
        sid_from_text(super::WINDOWS_KOI_SERVICE_SID)?,
        // NT SERVICE\ALL SERVICES.
        sid_from_text("S-1-5-80-0")?,
    ];
    for kind in [
        WinEveryoneSid,
        WinLocalSid,
        WinConsoleLogonSid,
        WinInteractiveSid,
        WinAuthenticatedUserSid,
        WinThisOrganizationSid,
        WinServiceSid,
        WinBuiltinUsersSid,
    ] {
        sids.push(Sid::well_known(kind, None)?);
    }
    Ok(TOKEN.get_or_init(|| sids))
}

fn users() -> io::Result<&'static Sid> {
    static USERS: OnceLock<Sid> = OnceLock::new();
    if let Some(sid) = USERS.get() {
        return Ok(sid);
    }
    let sid = Sid::well_known(WinBuiltinUsersSid, None)?;
    Ok(USERS.get_or_init(|| sid))
}

/// An access list of allow entries, each SID with its rights, built entry
/// by entry; a folder's entries pass to what is made inside it.
fn acl_of(entries: &[(&Sid, u32)], folder: bool) -> io::Result<Acl> {
    let mut size = std::mem::size_of::<ACL>();
    for (sid, _) in entries {
        // SAFETY: each SID is valid and owned by this process.
        size += ACE_HEAD + unsafe { GetLengthSid(sid.psid()) } as usize;
    }
    let mut buf = vec![0u32; size.div_ceil(4)];
    let len = (buf.len() * 4) as u32;
    // SAFETY: `buf` is writable for `len` bytes, a multiple of 4.
    if unsafe { InitializeAcl(buf.as_mut_ptr().cast(), len, ACL_REVISION) } == 0 {
        return Err(last_error("Cannot build the access list"));
    }
    let acl = Acl(buf);
    let inherit = if folder {
        OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
    } else {
        0
    };
    for (sid, rights) in entries {
        // SAFETY: the list was initialised with room for every entry, and
        // the SID is valid.
        let ok =
            unsafe { AddAccessAllowedAceEx(acl.ptr(), ACL_REVISION, inherit, *rights, sid.psid()) };
        if ok == 0 {
            return Err(last_error("Cannot build the access list"));
        }
    }
    Ok(acl)
}

/// The step's list: Local System and Administrators change it, Users read.
fn system_acl(folder: bool) -> io::Result<Acl> {
    acl_of(
        &[
            (system()?, FILE_ALL_ACCESS),
            (administrators()?, FILE_ALL_ACCESS),
            (users()?, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE),
        ],
        folder,
    )
}

/// A descriptor holding `acl`, protected, with no owner: the account that
/// makes the object owns it. It points at `acl`, which must outlive it.
fn descriptor(acl: &Acl) -> io::Result<Box<SECURITY_DESCRIPTOR>> {
    // SAFETY: a zeroed SECURITY_DESCRIPTOR is the plain struct
    // InitializeSecurityDescriptor expects to fill.
    let mut sd: Box<SECURITY_DESCRIPTOR> = Box::new(unsafe { std::mem::zeroed() });
    let psd: PSECURITY_DESCRIPTOR = (&mut *sd as *mut SECURITY_DESCRIPTOR).cast();
    // SAFETY: `psd` points at the boxed descriptor; the list is valid and
    // owned by the caller, who keeps it alive while the descriptor is used.
    let ok = unsafe {
        InitializeSecurityDescriptor(psd, SECURITY_DESCRIPTOR_REVISION) != 0
            && SetSecurityDescriptorDacl(psd, 1, acl.ptr(), 0) != 0
            && SetSecurityDescriptorControl(psd, SE_DACL_PROTECTED, SE_DACL_PROTECTED) != 0
    };
    if !ok {
        return Err(last_error("Cannot build the descriptor"));
    }
    Ok(sd)
}

/// The rights the allow entries of a list give any of `who` on the object
/// it guards. An entry that only passes to what is made inside the object
/// is skipped; a deny entry only takes rights away, so it is skipped too,
/// which can only make the answer larger. An entry of any other kind is
/// refused rather than guessed at. An owner among `who` may always read
/// and change the list.
///
/// # Safety
/// `owner` must be a valid SID, or null, and `dacl` a valid ACL, or null,
/// for the duration of the call.
unsafe fn rights_of(owner: PSID, dacl: *const ACL, who: &[&Sid]) -> Result<u32, String> {
    // SAFETY: `sid` is valid wherever this is called below.
    let theirs = |sid: PSID| who.iter().any(|w| unsafe { w.is(sid) });
    let mut rights = 0;
    // SAFETY: the caller promises a valid owner when it is not null.
    if !owner.is_null() && theirs(owner) {
        rights |= READ_CONTROL | WRITE_DAC;
    }
    if dacl.is_null() {
        return Err("it has no access list, which admits everyone".into());
    }
    let mut info = ACL_SIZE_INFORMATION {
        AceCount: 0,
        AclBytesInUse: 0,
        AclBytesFree: 0,
    };
    // SAFETY: `dacl` is a valid ACL; `info` is writable for its size.
    let ok = unsafe {
        GetAclInformation(
            dacl,
            (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
            std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    };
    if ok == 0 {
        return Err("its access list cannot be read".into());
    }
    for i in 0..info.AceCount {
        let mut ace: *mut c_void = ptr::null_mut();
        // SAFETY: `i` is below the list's entry count; on success `ace`
        // points inside the list, which outlives this loop.
        if unsafe { GetAce(dacl, i, &mut ace) } == 0 || ace.is_null() {
            return Err(format!("entry {i} cannot be read"));
        }
        // SAFETY: every entry starts with an ACE_HEADER.
        let header = unsafe { *ace.cast::<ACE_HEADER>() };
        match header.AceType {
            ACCESS_DENIED_ACE_TYPE => {}
            ACCESS_ALLOWED_ACE_TYPE if u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0 => {}
            ACCESS_ALLOWED_ACE_TYPE => {
                // SAFETY: an access-allowed entry is an ACCESS_ALLOWED_ACE,
                // whose mask and SID lie inside the entry.
                let (mask, sid) = unsafe {
                    let a = ace.cast::<ACCESS_ALLOWED_ACE>();
                    ((*a).Mask, ptr::addr_of_mut!((*a).SidStart).cast::<c_void>())
                };
                if theirs(sid) {
                    rights |= mask;
                }
            }
            other => return Err(format!("an entry of kind {other} is not one Koi reads")),
        }
    }
    Ok(rights)
}

/// Whether only Local System and Administrators may change what an owner
/// and list guard: one of them owns it, and no entry for anyone else gives
/// a right that changes it.
///
/// # Safety
/// As [`rights_of`].
unsafe fn kept_by_system(owner: PSID, dacl: *const ACL) -> Result<(), String> {
    let (system, administrators) = match (system(), administrators()) {
        (Ok(s), Ok(a)) => (s, a),
        _ => return Err("the system's SIDs could not be made".into()),
    };
    // SAFETY: the caller promises a valid owner when it is not null.
    if owner.is_null() || !unsafe { system.is(owner) || administrators.is(owner) } {
        return Err(if owner.is_null() {
            "it has no owner".into()
        } else {
            // SAFETY: as above.
            format!("owned by {}, not the system or Administrators", unsafe {
                sid_text(owner)
            })
        });
    }
    if dacl.is_null() {
        return Err("it has no access list, which admits everyone".into());
    }
    let mut info = ACL_SIZE_INFORMATION {
        AceCount: 0,
        AclBytesInUse: 0,
        AclBytesFree: 0,
    };
    // SAFETY: `dacl` is a valid ACL; `info` is writable for its size.
    let ok = unsafe {
        GetAclInformation(
            dacl,
            (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
            std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    };
    if ok == 0 {
        return Err("its access list cannot be read".into());
    }
    for i in 0..info.AceCount {
        let mut ace: *mut c_void = ptr::null_mut();
        // SAFETY: as in `rights_of`.
        if unsafe { GetAce(dacl, i, &mut ace) } == 0 || ace.is_null() {
            return Err(format!("entry {i} cannot be read"));
        }
        // SAFETY: every entry starts with an ACE_HEADER.
        let header = unsafe { *ace.cast::<ACE_HEADER>() };
        match header.AceType {
            ACCESS_DENIED_ACE_TYPE => {}
            ACCESS_ALLOWED_ACE_TYPE => {
                // SAFETY: as in `rights_of`.
                let (mask, sid) = unsafe {
                    let a = ace.cast::<ACCESS_ALLOWED_ACE>();
                    ((*a).Mask, ptr::addr_of_mut!((*a).SidStart).cast::<c_void>())
                };
                // SAFETY: a valid SID inside the list.
                let ours = unsafe { system.is(sid) || administrators.is(sid) };
                if !ours && mask & CHANGES != 0 {
                    // SAFETY: as above.
                    return Err(format!("an entry lets {} change it", unsafe {
                        sid_text(sid)
                    }));
                }
            }
            other => return Err(format!("an entry of kind {other} is not one Koi reads")),
        }
    }
    Ok(())
}

fn not_system(path: &Path, why: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("{} is not kept by the system: {why}", path.display()),
    )
}

/// Makes `folder` the step's folder: Local System and Administrators change
/// it, Users read. A new folder is created with that list, so it never has
/// another. A folder already there that neither the system nor
/// Administrators owns is never adopted, since any account may make one in
/// ProgramData; a link or junction at the name is refused too.
pub fn system_folder(folder: &Path) -> io::Result<()> {
    let acl = system_acl(true)?;
    if std::fs::symlink_metadata(folder).is_err() {
        if let Some(parent) = folder.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let sd = descriptor(&acl)?;
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: (&*sd as *const SECURITY_DESCRIPTOR).cast_mut().cast(),
            bInheritHandle: 0,
        };
        let name = wide(folder.as_os_str())?;
        // SAFETY: `name` is a null-terminated UTF-16 path and `sa` a valid
        // SECURITY_ATTRIBUTES whose descriptor and list are alive for the call.
        if unsafe { CreateDirectoryW(name.as_ptr(), &sa) } == 0 {
            return Err(last_error(&format!("Cannot make {}", folder.display())));
        }
    }
    let object = Object::open(folder, true, true)?;
    {
        let d = object.read()?;
        let (system, administrators) = (system()?, administrators()?);
        // SAFETY: the owner, when present, points inside `d`.
        let owned =
            !d.owner.is_null() && unsafe { system.is(d.owner) || administrators.is(d.owner) };
        if !owned {
            let who = if d.owner.is_null() {
                "no one".to_string()
            } else {
                // SAFETY: as above.
                unsafe { sid_text(d.owner) }
            };
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{} is owned by {who}, not by the system or Administrators, so Koi will \
                     not use it. Remove it, then run the command again",
                    folder.display()
                ),
            ));
        }
    }
    // SAFETY: the handle is open with WRITE_DAC; the list is valid and owned
    // by this process; the owner is left as it is.
    win32("Cannot protect the folder", unsafe {
        SetSecurityInfo(
            object.handle,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            acl.ptr(),
            ptr::null(),
        )
    })?;
    let d = object.read()?;
    // SAFETY: the owner and list point inside the descriptor `d` holds.
    unsafe { kept_by_system(d.owner, d.dacl) }.map_err(|why| not_system(folder, &why))
}

/// Checks the folder `path` is in, through its handle.
fn check_system_folder(path: &Path) -> io::Result<()> {
    let folder = path
        .parent()
        .ok_or_else(|| io::Error::other("A file of the step needs a folder"))?;
    let d = Object::open(folder, false, true)?.read()?;
    // SAFETY: the owner and list point inside the descriptor `d` holds.
    unsafe { kept_by_system(d.owner, d.dacl) }.map_err(|why| not_system(folder, &why))
}

/// Opens `path` to read it, only if it and its folder can be changed by
/// Local System and Administrators alone, checked through their handles;
/// `None` when there is no such file. A link, a junction or a folder at
/// the name is refused.
pub fn open_system_file(path: &Path) -> io::Result<Option<std::fs::File>> {
    check_system_folder(path)?;
    let name = wide(path.as_os_str())?;
    // SAFETY: `name` is a null-terminated UTF-16 path; the security
    // attributes and template may be null. The handle is checked before it
    // is used and owned by the File from here on.
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_READ | READ_CONTROL,
            FILE_SHARE_READ,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        let e = io::Error::last_os_error();
        if matches!(e.raw_os_error(), Some(c) if c == ERROR_FILE_NOT_FOUND as i32 || c == ERROR_PATH_NOT_FOUND as i32)
        {
            return Ok(None);
        }
        return Err(io::Error::new(
            e.kind(),
            format!("Cannot open {}: {e}", path.display()),
        ));
    }
    // SAFETY: the handle came from a successful CreateFileW and is owned
    // only by the File, which closes it.
    let file = unsafe { std::fs::File::from_raw_handle(handle) };
    let attributes = std::os::windows::fs::MetadataExt::file_attributes(&file.metadata()?);
    if attributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err(not_system(path, "it is a link, a junction or a folder"));
    }
    let d = read_descriptor(handle)?;
    // SAFETY: the owner and list point inside the descriptor `d` holds.
    unsafe { kept_by_system(d.owner, d.dacl) }.map_err(|why| not_system(path, &why))?;
    Ok(Some(file))
}

/// Writes `bytes` as `path` in the step's folder: a new file made with the
/// step's list, then put in place whole.
pub fn write_system_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write as _;
    check_system_folder(path)?;
    let building = path.with_extension("new");
    match std::fs::symlink_metadata(&building) {
        Ok(_) => std::fs::remove_file(&building)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let acl = system_acl(false)?;
    let sd = descriptor(&acl)?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: (&*sd as *const SECURITY_DESCRIPTOR).cast_mut().cast(),
        bInheritHandle: 0,
    };
    let name = wide(building.as_os_str())?;
    // SAFETY: `name` is a null-terminated UTF-16 path and `sa` a valid
    // SECURITY_ATTRIBUTES whose descriptor is alive for the call.
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_WRITE,
            0,
            &sa,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return Err(last_error(&format!("Cannot write {}", building.display())));
    }
    // SAFETY: the handle came from a successful CreateFileW and is owned
    // only by the File, which closes it.
    let mut file = unsafe { std::fs::File::from_raw_handle(handle) };
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&building, path)
}

/// Refuses `path`, a file or a folder, when Koi's service account may change
/// it: the step's program and its folder must not be Koi's to replace.
pub fn koi_service_cannot_change(path: &Path) -> io::Result<()> {
    let folder = std::fs::symlink_metadata(path)?.is_dir();
    let d = Object::open(path, false, folder)?.read()?;
    let token: Vec<&Sid> = koi_service_token()?.iter().collect();
    // SAFETY: the owner and list point inside the descriptor `d` holds.
    let rights = unsafe { rights_of(d.owner, d.dacl, &token) }.map_err(|why| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{}: {why}", path.display()),
        )
    })?;
    if rights & CHANGES != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "Koi's service account may change {} (rights {rights:#x}), so the system step \
                 cannot run it",
                path.display()
            ),
        ));
    }
    Ok(())
}

/// Gives the step's service its list: Local System and Administrators have
/// full control, Koi's service account may start it and read whether it
/// runs, any signed-in account may read whether it runs. Then reads the
/// list back from Windows and checks that Koi's account, through every
/// group its token holds, may do no more than start it and read its state,
/// and that Local System and Administrators keep full control.
///
/// # Safety
/// `service` must be a service handle opened with `READ_CONTROL` and
/// `WRITE_DAC`, alive for the call.
pub unsafe fn guard_system_service(service: SC_HANDLE) -> io::Result<()> {
    let koi = koi_service()?;
    let signed_in = Sid::well_known(WinAuthenticatedUserSid, None)?;
    let acl = acl_of(
        &[
            (system()?, SERVICE_ALL_ACCESS),
            (administrators()?, SERVICE_ALL_ACCESS),
            (koi, KOI_MAY),
            (&signed_in, SERVICE_QUERY_STATUS),
        ],
        false,
    )?;
    let sd = descriptor(&acl)?;
    // SAFETY: the caller promises a service handle opened with WRITE_DAC;
    // the descriptor and its list are alive for the call.
    if unsafe {
        SetServiceObjectSecurity(
            service,
            DACL_SECURITY_INFORMATION,
            (&*sd as *const SECURITY_DESCRIPTOR).cast_mut().cast(),
        )
    } == 0
    {
        return Err(last_error("Cannot set the system step's access list"));
    }
    // SAFETY: as above, the handle was opened with READ_CONTROL.
    unsafe { check_system_service(service) }
}

/// Reads the step's service list back and checks it as
/// [`guard_system_service`] describes.
///
/// # Safety
/// `service` must be a service handle opened with `READ_CONTROL`.
pub unsafe fn check_system_service(service: SC_HANDLE) -> io::Result<()> {
    let what = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let mut needed = 0u32;
    // SAFETY: a null buffer of size 0 asks for the size needed.
    unsafe { QueryServiceObjectSecurity(service, what, ptr::null_mut(), 0, &mut needed) };
    let mut buf = vec![0u64; (needed as usize).div_ceil(8).max(1)];
    // SAFETY: `buf` is writable for at least `needed` bytes and aligned for
    // a descriptor; the handle is the caller's.
    if unsafe {
        QueryServiceObjectSecurity(
            service,
            what,
            buf.as_mut_ptr().cast(),
            (buf.len() * 8) as u32,
            &mut needed,
        )
    } == 0
    {
        return Err(last_error("Cannot read the system step's access list"));
    }
    let psd: PSECURITY_DESCRIPTOR = buf.as_mut_ptr().cast();
    let (mut owner, mut dacl): (PSID, *mut ACL) = (ptr::null_mut(), ptr::null_mut());
    let (mut defaulted, mut present) = (0, 0);
    // SAFETY: `psd` is the self-relative descriptor Windows wrote into
    // `buf`; the owner and list it returns point inside `buf`, which
    // outlives every use below.
    if unsafe {
        GetSecurityDescriptorOwner(psd, &mut owner, &mut defaulted) == 0
            || GetSecurityDescriptorDacl(psd, &mut present, &mut dacl, &mut defaulted) == 0
    } {
        return Err(last_error("Cannot read the system step's access list"));
    }
    if present == 0 {
        dacl = ptr::null_mut();
    }
    let refused = |why: String| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("The system step's access list is not as Koi set it: {why}"),
        )
    };
    let token: Vec<&Sid> = koi_service_token()?.iter().collect();
    // SAFETY: the owner and list point inside `buf`.
    let koi = unsafe { rights_of(owner, dacl, &token) }.map_err(refused)?;
    if koi & !KOI_MAY != 0 {
        return Err(refused(format!(
            "Koi's service account may do more than start it and read its state (rights {koi:#x})"
        )));
    }
    for (who, sid) in [
        ("the system", system()?),
        ("Administrators", administrators()?),
    ] {
        // SAFETY: as above.
        let rights = unsafe { rights_of(owner, dacl, &[sid]) }.map_err(refused)?;
        if rights & SERVICE_ALL_ACCESS != SERVICE_ALL_ACCESS {
            return Err(refused(format!(
                "{who} lack full control (rights {rights:#x})"
            )));
        }
    }
    Ok(())
}

/// At install, as an administrator: gives Koi's data folder and all in it
/// to Koi's service account, `NT SERVICE\koi`, beside Local System and
/// Administrators, so the service can open what the installer and an
/// earlier Local System service wrote there. Every entry is checked
/// before anything changes, through its handle: a link or junction, a
/// file with more than one name, or an entry another account owns is
/// refused and nothing changes. Returns how many entries it set.
pub fn give_to_koi_service(root: &Path) -> io::Result<usize> {
    let (koi, system, administrators) = (koi_service()?, system()?, administrators()?);
    let mut found: Vec<(std::path::PathBuf, bool)> = vec![(root.to_path_buf(), true)];
    let mut at = 0;
    while at < found.len() {
        let (path, folder) = found[at].clone();
        let object = Object::open(&path, false, folder)?;
        let d = object.read()?;
        // SAFETY: the owner, when present, points inside `d`.
        let owned = !d.owner.is_null()
            && unsafe { koi.is(d.owner) || system.is(d.owner) || administrators.is(d.owner) };
        if !owned {
            return Err(not_private(
                &path,
                "another account owns it; nothing was changed",
            ));
        }
        if folder {
            for entry in std::fs::read_dir(&path)? {
                let entry = entry?;
                // A link's own type, never its target's.
                let kind = entry.file_type()?;
                if kind.is_symlink() {
                    return Err(not_private(
                        &entry.path(),
                        "a link or junction; nothing was changed",
                    ));
                }
                found.push((entry.path(), kind.is_dir()));
            }
        } else {
            let mut info = FILE_STANDARD_INFO::default();
            // SAFETY: `info` is writable for its size, and the handle is open.
            if unsafe {
                GetFileInformationByHandleEx(
                    object.handle,
                    FileStandardInfo,
                    (&mut info as *mut FILE_STANDARD_INFO).cast(),
                    std::mem::size_of::<FILE_STANDARD_INFO>() as u32,
                )
            } == 0
            {
                return Err(last_error("Cannot read the file's links"));
            }
            if info.NumberOfLinks != 1 {
                return Err(not_private(
                    &path,
                    "it has more than one name; nothing was changed",
                ));
            }
        }
        at += 1;
    }
    let entries = [
        (system, FILE_ALL_ACCESS),
        (administrators, FILE_ALL_ACCESS),
        (koi, FILE_ALL_ACCESS),
    ];
    let (folders, files) = (acl_of(&entries, true)?, acl_of(&entries, false)?);
    for (path, folder) in &found {
        let object = Object::open(path, true, *folder)?;
        let acl = if *folder { &folders } else { &files };
        // SAFETY: the handle is open with WRITE_DAC and WRITE_OWNER; the
        // owner SID and the list are valid and owned by this process.
        win32("Cannot give the folder to Koi's account", unsafe {
            SetSecurityInfo(
                object.handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION
                    | DACL_SECURITY_INFORMATION
                    | PROTECTED_DACL_SECURITY_INFORMATION,
                administrators.psid(),
                ptr::null_mut(),
                acl.ptr(),
                ptr::null(),
            )
        })?;
    }
    Ok(found.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Row 0.10, option B, the hostile case: Koi's account may start the
    /// system step and read its state, nothing more. An entry that gives it
    /// more, directly, through a group its token holds, or by owning the
    /// service, is found, so the install refuses the list.
    #[test]
    fn koi_s_account_may_only_start_the_system_step() {
        use windows_sys::Win32::System::Services::SERVICE_CHANGE_CONFIG;
        let (koi, system, admins) = (
            koi_service().unwrap(),
            system().unwrap(),
            administrators().unwrap(),
        );
        let signed_in = Sid::well_known(WinAuthenticatedUserSid, None).unwrap();
        let token: Vec<&Sid> = koi_service_token().unwrap().iter().collect();
        let rights = |owner: &Sid, entries: &[(&Sid, u32)]| {
            let acl = acl_of(entries, false).unwrap();
            // SAFETY: the owner and the list are valid and owned here.
            unsafe { rights_of(owner.psid(), acl.ptr(), &token) }.unwrap()
        };
        let set = [
            (system, SERVICE_ALL_ACCESS),
            (admins, SERVICE_ALL_ACCESS),
            (koi, KOI_MAY),
            (&signed_in, SERVICE_QUERY_STATUS),
        ];
        assert_eq!(rights(system, &set), KOI_MAY);
        assert_ne!(
            rights(system, &[(koi, KOI_MAY | SERVICE_CHANGE_CONFIG)]) & !KOI_MAY,
            0
        );
        assert_ne!(rights(system, &[(&signed_in, WRITE_DAC)]) & !KOI_MAY, 0);
        assert_ne!(rights(koi, &[(koi, KOI_MAY)]) & !KOI_MAY, 0);
    }

    /// Row 0.10, option B: the step trusts a file only Local System and
    /// Administrators may change. One that Users may write, or a person
    /// owns, is refused; one Users may only read is not.
    #[test]
    fn the_step_trusts_only_what_the_system_keeps() {
        let (system, admins, users) = (
            system().unwrap(),
            administrators().unwrap(),
            users().unwrap(),
        );
        let kept = |owner: &Sid, users_may: u32| {
            let acl = acl_of(
                &[
                    (system, FILE_ALL_ACCESS),
                    (admins, FILE_ALL_ACCESS),
                    (users, users_may),
                ],
                false,
            )
            .unwrap();
            // SAFETY: the owner and the list are valid and owned here.
            unsafe { kept_by_system(owner.psid(), acl.ptr()) }
        };
        assert!(kept(admins, FILE_GENERIC_READ).is_ok());
        assert!(kept(admins, FILE_GENERIC_READ | FILE_WRITE_DATA).is_err());
        assert!(kept(users, FILE_GENERIC_READ).is_err());
    }

    /// Review H2: an elevated command refuses a socket in a folder that
    /// another account may write, since that account could have bound it,
    /// and takes one in a folder only Koi's accounts may write. The other
    /// account's entry is set in this process, on a throwaway folder.
    #[test]
    fn a_command_refuses_a_socket_in_a_folder_another_account_may_write() {
        let scratch = tempfile::tempdir().unwrap();
        let folder = scratch.path().join("authority");
        let path = folder.join("authority.sock");
        let _listener = crate::private::LocalListener::bind(&path).unwrap();
        crate::private::connect_checked(&path).unwrap();
        let other = Sid::well_known(WinLocalServiceSid, None).unwrap();
        let me = local_identity().unwrap();
        let acl = build_acl(me, true, &[administrators().unwrap(), &other]).unwrap();
        set_access(&folder, me, &acl).unwrap();
        let e = crate::private::connect_checked(&path).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");
        assert!(e.to_string().contains("S-1-5-19"), "{e}");
    }

    /// Review H2 on Windows: an elevated command's token carries its user's
    /// SID, as that user's unelevated programs do. A folder that account
    /// owns, or that names it, is refused for an elevated command and taken
    /// for an unelevated one. Built here as the elevation would make it, so
    /// it runs unelevated too.
    #[test]
    fn an_elevated_command_refuses_a_folder_its_user_s_programs_could_write() {
        let (user, admins, koi) = (
            own().unwrap(),
            administrators().unwrap(),
            koi_service().unwrap(),
        );
        let owned = build_acl(user, true, &[]).unwrap();
        let naming = build_acl(admins, true, &[user]).unwrap();
        let check = |owner: &Sid, acl: &Acl, elevated: bool| {
            let me = identity_for(user, elevated).unwrap();
            // SAFETY: the SIDs and lists are valid and owned here.
            unsafe { admits_only(owner.psid(), acl.ptr(), true, me, true, Some(koi)) }
        };
        assert_eq!(check(user, &owned, false), Ok(()));
        assert!(check(user, &owned, true).unwrap_err().contains("owned by"));
        assert_eq!(check(admins, &naming, false), Ok(()));
        assert!(check(admins, &naming, true)
            .unwrap_err()
            .contains("an entry admits"));
        let made = build_acl(admins, true, &[]).unwrap();
        assert_eq!(check(admins, &made, true), Ok(()));
        // Koi's own accounts are not a person's: they stay themselves.
        let system = system().unwrap();
        assert!(ptr::eq(identity_for(system, true).unwrap(), system));
        assert!(ptr::eq(identity_for(koi, true).unwrap(), koi));
    }

    /// Review M4: a private file is created private. While Koi holds it, no
    /// other handle can open it to read or write; its owner is this
    /// account and its protected list names only Local System and this
    /// account from the start, read back through a handle; and a name in
    /// use, a planted junction included, is refused, not opened. M6: a file
    /// for local administration also admits an elevated administrator, and
    /// passes the same check.
    #[test]
    fn a_private_file_is_created_private_unshared_and_never_over_a_name_in_use() {
        let scratch = tempfile::tempdir().unwrap();
        let file = scratch.path().join("stage");
        let held = new_private_file(&file).unwrap();
        let other = std::fs::OpenOptions::new()
            .read(true)
            .open(&file)
            .unwrap_err();
        // ERROR_SHARING_VIOLATION.
        assert_eq!(other.raw_os_error(), Some(32), "{other}");
        let object = Object::open(&file, false, false).unwrap();
        object.check(own().unwrap()).unwrap();
        assert!(object.read().unwrap().protected);
        drop(object);
        drop(held);
        let again = new_private_file(&file).unwrap_err();
        assert_eq!(again.kind(), io::ErrorKind::AlreadyExists, "{again}");

        let target = scratch.path().join("elsewhere");
        std::fs::create_dir(&target).unwrap();
        let planted = scratch.path().join("planted");
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&planted)
            .arg(&target)
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
        // Windows refuses a file over a folder or junction as access denied.
        let refused = new_local_file(&planted).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied, "{refused}");
        assert_eq!(std::fs::read_dir(&target).unwrap().count(), 0);

        let local = scratch.path().join("local");
        drop(new_local_file(&local).unwrap());
        super::check_private(&[&local]).unwrap();
    }

    /// Review finding 6: a file whose access list also admits another
    /// account is refused. The list is set in this process, on a throwaway
    /// file, as an attacker with write access to it could.
    #[test]
    fn a_file_that_admits_another_account_is_refused() {
        let scratch = tempfile::tempdir().unwrap();
        let file = scratch.path().join("key");
        crate::private::write_private(&file, b"TEST").unwrap();
        let everyone = Sid::well_known(WinWorldSid, None).unwrap();
        let acl = build_acl(own().unwrap(), false, &[&everyone]).unwrap();
        set_access(&file, own().unwrap(), &acl).unwrap();
        let refused = super::check_private(&[&file]).unwrap_err().to_string();
        assert!(refused.contains("S-1-1-0"), "{refused}");
    }

    /// Brief F: GitHub's runner runs as the built-in Administrator (RID 500),
    /// which SDDL writes `LA`, and the string check refused Koi's own files.
    /// Owners and entries are now SIDs compared as SIDs. Owned by this
    /// account, a file passes; and an access list owned by and naming the
    /// RID-500 account, or LocalService (`LS`), passes for that account,
    /// whatever its abbreviation, while one more entry is refused. The lists
    /// are built in memory and applied to nothing.
    #[test]
    fn an_owner_is_its_sid_whatever_its_abbreviation_and_a_foreign_entry_is_refused() {
        let scratch = tempfile::tempdir().unwrap();
        let file = scratch.path().join("key");
        crate::private::write_private(&file, b"TEST").unwrap();
        super::check_private(&[&file]).unwrap();

        let mut domain = vec![0u32; (SECURITY_MAX_SID_SIZE as usize).div_ceil(4)];
        let mut size = SECURITY_MAX_SID_SIZE;
        // SAFETY: this account's SID is valid; `domain` is writable for `size`.
        let ok = unsafe {
            GetWindowsAccountDomainSid(own().unwrap().psid(), domain.as_mut_ptr().cast(), &mut size)
        };
        // An account in a Windows account domain has one; the RID-500 case
        // is then always tried.
        assert!(ok != 0 || !own_sid().unwrap().starts_with("S-1-5-21-"));
        let mut accounts = vec![Sid::well_known(WinLocalServiceSid, None).unwrap()];
        if ok != 0 {
            let domain = Sid(domain);
            accounts.push(Sid::well_known(WinAccountAdministratorSid, Some(&domain)).unwrap());
        }
        let everyone = Sid::well_known(WinWorldSid, None).unwrap();
        for account in &accounts {
            let acl = build_acl(account, true, &[]).unwrap();
            // SAFETY: the SID and the list are valid and owned here.
            let passed =
                unsafe { admits_only(account.psid(), acl.ptr(), true, account, true, None) };
            assert_eq!(passed, Ok(()));
            let wider = build_acl(account, true, &[&everyone]).unwrap();
            // SAFETY: as above.
            let refused =
                unsafe { admits_only(account.psid(), wider.ptr(), true, account, true, None) }
                    .unwrap_err();
            assert!(refused.contains("S-1-1-0"), "{refused}");
            // SAFETY: as above.
            let inherits =
                unsafe { admits_only(account.psid(), acl.ptr(), false, account, true, None) };
            assert!(inherits.is_err());
            // Another account's view of the same list: owned by someone else.
            // SAFETY: as above.
            let foreign =
                unsafe { admits_only(account.psid(), acl.ptr(), true, &everyone, true, None) };
            assert!(foreign.unwrap_err().contains("owned by"));
        }
    }

    /// Gate review: a junction planted at a private folder's name is
    /// refused, and the folder it points to keeps its access list. The
    /// junction and its target are throwaway user data in a temp folder.
    #[test]
    fn a_junction_at_the_name_is_refused_and_its_target_is_unchanged() {
        let scratch = tempfile::tempdir().unwrap();
        let target = scratch.path().join("target");
        std::fs::create_dir(&target).unwrap();
        let listed = |p: &Path| {
            let o = Object::open(p, false, true).unwrap();
            let d = o.read().unwrap();
            let mut info = ACL_SIZE_INFORMATION {
                AceCount: 0,
                AclBytesInUse: 0,
                AclBytesFree: 0,
            };
            // SAFETY: the list points inside `d`, alive for the call.
            unsafe {
                GetAclInformation(
                    d.dacl,
                    (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
                    std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                    AclSizeInformation,
                )
            };
            // SAFETY: as above; the used bytes are inside the list.
            let bytes = unsafe {
                std::slice::from_raw_parts(d.dacl.cast::<u8>(), info.AclBytesInUse as usize)
            }
            .to_vec();
            (bytes, d.protected)
        };
        let before = listed(&target);
        let link = scratch.path().join("private");
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(&target)
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
        let refused = super::private_folder(&link).unwrap_err().to_string();
        assert!(refused.contains("link or junction"), "{refused}");
        assert_eq!(listed(&target), before);
    }
}

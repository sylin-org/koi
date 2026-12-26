//! Cache a live process object, never a bare PID. All four listener slots
//! and outgoing calls use the same verification path.
use std::{
    io,
    time::{Duration, Instant},
};

const TTL: Duration = Duration::from_secs(30);
const IMAGE: &str = r"C:\Program Files\Koi\koi.exe";

fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}

struct Verified<H> {
    pid: u32,
    handle: H,
    checked: Instant,
}

// No await while the slot is held. Taking the entry first makes every failed
// query (including the second pipe probe) invalidate the previous decision.
fn check<H>(
    slot: &mut Option<Verified<H>>,
    mut server: impl FnMut() -> io::Result<(u32, u32)>,
    authenticate: impl FnOnce(u32) -> io::Result<H>,
    alive: impl Fn(&H) -> bool,
) -> io::Result<()> {
    let old = slot.take();
    let (pid, session) = server()?;
    if pid == 0 || session != 0 {
        return Err(denied());
    }
    let entry = match old {
        Some(entry) if entry.pid == pid && entry.checked.elapsed() < TTL => entry,
        _ => Verified {
            pid,
            handle: authenticate(pid)?,
            checked: Instant::now(),
        },
    };
    if server()? != (pid, session) || !alive(&entry.handle) {
        return Err(denied());
    }
    *slot = Some(entry);
    Ok(())
}

fn identity(image: &str, system: bool, created: u64, before_open: u64) -> bool {
    system && image.eq_ignore_ascii_case(IMAGE) && created != 0 && created <= before_open
}

#[cfg(windows)]
pub(super) fn verify(
    before_open: u64,
    server: impl FnMut() -> io::Result<(u32, u32)>,
) -> io::Result<()> {
    use std::sync::Mutex;
    use winsafe::{HPROCESS, IsWellKnownSid, TokenInfo, co, guard::CloseHandleGuard};
    struct Process {
        handle: CloseHandleGuard<HPROCESS>,
        created: u64,
    }
    static PIN: Mutex<Option<Verified<Process>>> = Mutex::new(None);
    let mut slot = PIN.lock().map_err(|_| denied())?;
    check(
        &mut slot,
        server,
        |pid| {
            let process = HPROCESS::OpenProcess(
                co::PROCESS::QUERY_LIMITED_INFORMATION | co::PROCESS::SYNCHRONIZE,
                false,
                pid,
            )
            .map_err(|_| denied())?;
            let (created, _, _, _) = process.GetProcessTimes().map_err(|_| denied())?;
            let image = process
                .QueryFullProcessImageName(co::PROCESS_NAME::WIN32)
                .map_err(|_| denied())?;
            let token = process
                .OpenProcessToken(co::TOKEN::QUERY)
                .map_err(|_| denied())?;
            let TokenInfo::User(user) = token
                .GetTokenInformation(co::TOKEN_INFORMATION_CLASS::User)
                .map_err(|_| denied())?
            else {
                return Err(denied());
            };
            let system = user
                .User
                .Sid()
                .is_some_and(|sid| IsWellKnownSid(sid, co::WELL_KNOWN_SID_TYPE::LocalSystem));
            let created = u64::from(created);
            if !identity(&image, system, created, before_open) {
                return Err(denied());
            }
            Ok(Process {
                handle: process,
                created,
            })
        },
        |p| {
            // Concurrent connects may finish out of order. Even a cache hit
            // must predate this particular connection attempt.
            p.created <= before_open
                && p.handle
                    .WaitForSingleObject(Some(0))
                    .is_ok_and(|s| s == co::WAIT::TIMEOUT)
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn pool_reuses_live_handle_until_expiry_or_server_change() {
        let probes = Cell::new(0);
        let authenticate = |pid| {
            probes.set(probes.get() + 1);
            Ok(pid)
        };
        let mut slot = None;
        for _ in 0..64 {
            check(&mut slot, || Ok((42, 0)), authenticate, |_| true).expect("same server");
        }
        assert_eq!(probes.get(), 1);
        check(&mut slot, || Ok((43, 0)), authenticate, |_| true).expect("new server");
        assert_eq!(probes.get(), 2);
        slot.as_mut().expect("cached").checked -= TTL;
        check(&mut slot, || Ok((43, 0)), authenticate, |_| true).expect("refresh");
        assert_eq!(probes.get(), 3);
    }

    #[test]
    fn exited_handle_pid_reuse_and_failed_probes_invalidate_trust() {
        let mut slot = None;
        let server = || Ok((17, 0));
        check(&mut slot, server, Ok, |_| true).expect("pin");
        assert!(check(&mut slot, server, Ok, |_| false).is_err());
        assert!(slot.is_none());
        assert!(check(&mut slot, server, |_| Err(denied()), |_| true).is_err());
        check(&mut slot, server, Ok, |_| true).expect("new pin");
        assert!(check(&mut slot, || Err(denied()), Ok, |_| true).is_err());
        assert!(slot.is_none());
        let mut pid = 17;
        assert!(
            check(
                &mut slot,
                || {
                    pid += 1;
                    Ok((pid, 0))
                },
                Ok,
                |_| true
            )
            .is_err()
        );
        assert!(slot.is_none());
        assert!(check(&mut slot, || Ok((17, 1)), Ok, |_| true).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn native_verifier_rejects_this_test_process() {
        let result = verify(winsafe::GetSystemTimeAsFileTime().into(), || {
            Ok((std::process::id(), 0))
        });
        assert_eq!(
            result
                .expect_err("test executable is not the daemon")
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn spoofed_image_user_or_creation_time_is_rejected() {
        assert!(identity(IMAGE, true, 1, 2));
        assert!(!identity(IMAGE, false, 1, 2));
        assert!(!identity(r"C:\Temp\koi.exe", true, 1, 2));
        assert!(!identity(IMAGE, true, 3, 2));
    }
}

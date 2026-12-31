//! Native notifications are hints. Missing procfs or unsupported platforms
//! leave the shared model's timer and explicit invalidations active.
use crate::kernel::{Kernel, machine::Model};

pub(crate) fn machine(kernel: &Kernel) -> &Model {
    kernel.machine_model(|| {
        Model::start(super::detect_local_hostname, |wake| {
            #[cfg(target_os = "linux")]
            {
                subscribe(wake).ok()
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = wake;
            }
        })
    })
}

#[cfg(target_os = "linux")]
fn subscribe(
    wake: std::sync::Arc<tokio::sync::Notify>,
) -> std::io::Result<std::os::unix::net::UnixStream> {
    use rustix::event::{PollFd, PollFlags, poll};
    use std::os::unix::net::UnixStream;

    // sysctl files report POLLPRI on change. Ordinary read readiness is
    // permanent. Closing the cancellation socket also wakes a blocked poll.
    let file = std::fs::File::open("/proc/sys/kernel/hostname")?;
    let (cancel, stop) = UnixStream::pair()?;
    std::thread::Builder::new()
        .name("koi-hostname".into())
        .spawn(move || {
            let mut events = [
                PollFd::new(&stop, PollFlags::IN),
                PollFd::new(&file, PollFlags::PRI),
            ];
            loop {
                match poll(&mut events, None) {
                    Err(rustix::io::Errno::INTR) => continue,
                    Err(_) => return,
                    Ok(_) if !events[0].revents().is_empty() => return,
                    Ok(_) if events[1].revents().contains(PollFlags::PRI) => wake.notify_one(),
                    Ok(_) => return,
                }
            }
        })?;
    Ok(cancel)
}

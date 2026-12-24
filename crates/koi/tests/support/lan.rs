use koi::kernel::{Kernel, LanLink};
use tokio::sync::watch;

/// Select a documentation-only subnet independently of host interfaces.
/// The test servers still bind to loopback and never dial this address.
pub fn fixture_lan(kernel: &Kernel) -> watch::Sender<Option<LanLink>> {
    let (tx, rx) = watch::channel(Some(LanLink {
        name: "test0".into(),
        ip: [192, 0, 2, 5].into(),
        index: Some(1),
        netmask: [255, 255, 255, 0].into(),
    }));
    kernel.inject_lan(rx);
    tx
}

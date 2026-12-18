//! Certmesh's mDNS advertisement (ADR-048 section 14, plan Phase 2 item 11).
//!
//! Certmesh decides what it advertises, the day's tag and its peer port,
//! through the [`MdnsAdvertiser`] port; this supervisor holds that wish in
//! Koi's own mDNS, replaces the record when the wish changes (a new day, a
//! new roster) and withdraws it at shutdown. Browsing needs nothing here:
//! the mDNS snapshot bridge already keeps every advertised type warm, and
//! Certmesh reads it through `MdnsSnapshot`.

use std::sync::Arc;
use std::time::Duration;

use koi_common::integration::{MdnsAdvertisement, MdnsAdvertiser};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

const RETRY: Duration = Duration::from_secs(5);

/// Spawn the supervisor. The returned task belongs to the composition and
/// withdraws its record when `cancel` fires.
pub fn spawn_advertisement(
    mdns: Arc<koi_mdns::MdnsCore>,
    advertiser: Arc<dyn MdnsAdvertiser>,
    cancel: CancellationToken,
) -> JoinHandle<()> {
    let mut wishes = advertiser.watch_advertisement();
    tokio::spawn(async move {
        // Session ownership reaps the record on every abnormal exit.
        let session = mdns.open_registration_session();
        let mut held: Option<(Arc<MdnsAdvertisement>, String)> = None;
        loop {
            let wish = wishes.borrow_and_update().clone();
            let current = held.as_ref().map(|(ad, _)| ad.clone());
            let mut settled = true;
            if current != wish {
                if let Some((_, id)) = held.take() {
                    if let Err(error) = mdns.unregister(&id).await {
                        tracing::debug!(%error, "Certmesh advertisement withdrawal will retry");
                        held = current.map(|ad| (ad, id));
                        settled = false;
                    }
                }
                if let (None, Some(ad)) = (&held, &wish) {
                    let payload = koi_mdns::protocol::RegisterPayload {
                        name: ad.instance.clone(),
                        service_type: ad.service_type.clone(),
                        port: ad.port,
                        ip: None,
                        lease_secs: None,
                        txt: ad.txt.clone(),
                    };
                    match mdns
                        .register_with_policy(
                            payload,
                            koi_mdns::LeasePolicy::Session {
                                grace: Duration::ZERO,
                            },
                            Some(session.id().clone()),
                        )
                        .await
                    {
                        Ok(result) => {
                            tracing::info!(
                                port = ad.port,
                                "Certmesh peer port advertised over mDNS"
                            );
                            held = Some((ad.clone(), result.id));
                        }
                        Err(error) => {
                            tracing::warn!(%error, "Certmesh advertisement will retry");
                            settled = false;
                        }
                    }
                }
            }
            tokio::select! {
                _ = cancel.cancelled() => break,
                changed = wishes.changed() => if changed.is_err() { break },
                _ = tokio::time::sleep(RETRY), if !settled => {}
            }
        }
        if let Some((_, id)) = held {
            let _ = mdns.unregister(&id).await;
        }
    })
}

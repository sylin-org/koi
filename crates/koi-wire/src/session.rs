//! Lifecycle-driven offer registration. No background task outlives run_until.
use crate::{
    ClientError, DaemonLifecycle, KoiClient, Lifetime, OfferSpec, ReadinessReport,
    ReplaceOffersRequest,
};
use futures_util::StreamExt;
use tokio::time::{Duration, sleep};

pub struct OfferSession {
    client: KoiClient,
    owner: String,
    heartbeat: Duration,
}
impl OfferSession {
    pub fn new(client: KoiClient, owner: impl Into<String>) -> Self {
        Self {
            client,
            owner: owner.into(),
            heartbeat: Duration::from_secs(3),
        }
    }
    pub fn with_heartbeat(mut self, interval: Duration) -> Self {
        self.heartbeat = interval.max(Duration::from_millis(50));
        self
    }
    /// Re-evaluate on every heartbeat. Lease offers are renewed even if the
    /// snapshot hasn't changed. Use a heartbeat shorter than all evidence TTLs.
    /// Signal shutdown and await completion to confirm withdrawal.
    pub async fn run_until(
        &self,
        mut snapshot: impl FnMut() -> (Vec<OfferSpec>, Vec<ReadinessReport>),
        shutdown: impl Future<Output = ()>,
    ) -> Result<(), ClientError> {
        tokio::pin!(shutdown);
        let mut delay = Duration::from_millis(100);
        let mut previous = None;
        let mut request = ReplaceOffersRequest {
            owner: self.owner.clone(),
            offers: vec![],
        };
        'session: loop {
            let result = tokio::select! {
                _=&mut shutdown=>break,
                result=self.client.watch_lifecycle()=>result,
            };
            if let Ok(mut stream) = result {
                let mut active = None;
                loop {
                    tokio::select! {
                        biased;
                        _=&mut shutdown=>break 'session,
                        event=stream.next()=>{
                            let Some(Ok(DaemonLifecycle::Ready{instance_id}))=event else{break};
                            active=Some(instance_id);
                        }
                        _=sleep(self.heartbeat),if active.is_some()=>{}
                    }
                    let (offers, reports) = snapshot();
                    if active != previous
                        || offers != request.offers
                        || offers.iter().any(|o| o.lifetime == Lifetime::Lease)
                    {
                        request.offers = offers;
                        if self.client.replace_offers(&request).await.is_err() {
                            previous = None;
                            break;
                        }
                        previous = active.clone();
                    }
                    if !reports.is_empty()
                        && self.client.report_readiness_batch(&reports).await.is_err()
                    {
                        previous = None;
                        break;
                    }
                    delay = Duration::from_millis(100);
                }
            }
            tokio::select! {_=&mut shutdown=>break, _=sleep(delay)=>{}}
            delay = (delay * 2).min(Duration::from_secs(5));
        }
        request.offers.clear();
        self.client.replace_offers(&request).await.map(|_| ())
    }
}

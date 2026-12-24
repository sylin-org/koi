//! Limits apply before costly invitation and knock processing.
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::time::{Duration, Instant};

pub(super) const MAX_KNOCKS: usize = 64;
pub(super) const MAX_INVITES: usize = 32;

pub(super) fn enqueue<T>(
    queue: &mut BTreeMap<String, T>,
    id: String,
    value: T,
    cap: usize,
    timestamp: impl Fn(&T) -> u64,
) {
    if queue.len() >= cap
        && !queue.contains_key(&id)
        && let Some(oldest) = queue
            .iter()
            .min_by_key(|(_, item)| timestamp(item))
            .map(|(key, _)| key.clone())
    {
        queue.remove(&oldest);
    }
    queue.insert(id, value);
}

#[derive(Default)]
pub(super) struct AdmissionLimits(HashMap<IpAddr, (Instant, u8)>);
impl AdmissionLimits {
    pub(super) fn allow(&mut self, ip: IpAddr, now: Instant) -> bool {
        let ip = ip.to_canonical();
        self.0.retain(|_, (since, _)| {
            now.saturating_duration_since(*since) < Duration::from_secs(60)
        });
        if self.0.len() >= 256 && !self.0.contains_key(&ip) {
            return false;
        }
        let (_, used) = self.0.entry(ip).or_insert((now, 0));
        if *used >= 8 {
            return false;
        }
        *used += 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admission_windows_are_scoped_bounded_and_expire() {
        let mut limits = AdmissionLimits::default();
        let now = Instant::now();
        let ip = IpAddr::from([127, 0, 0, 1]);
        for _ in 0..8 {
            assert!(limits.allow(ip, now));
        }
        assert!(!limits.allow("::ffff:127.0.0.1".parse().unwrap(), now));
        for i in 1..=255 {
            assert!(limits.allow(IpAddr::from([10, 0, 0, i]), now));
        }
        assert!(!limits.allow(IpAddr::from([10, 0, 1, 1]), now));
        assert!(limits.allow(ip, now + Duration::from_secs(60)));
        assert_eq!(limits.0.len(), 1);
        let mut queue = BTreeMap::new();
        for i in 0..100 {
            enqueue(&mut queue, i.to_string(), i, MAX_INVITES, |n| *n);
        }
        assert_eq!(queue.len(), 32);
        assert_eq!(queue.values().min(), Some(&68));
    }
}

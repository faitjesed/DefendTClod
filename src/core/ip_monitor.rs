use crate::platform;
use std::{
    net::IpAddr,
    sync::{mpsc, Arc, Mutex},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
#[derive(Clone, Default)]
pub struct Observation {
    ip: Option<IpAddr>,
    checked: Option<Instant>,
    epoch: u64,
    interface_id: Option<u64>,
    confirmations: u8,
    previous_match: Option<Instant>,
}

impl Observation {
    pub fn seconds_since_check(&self) -> Option<u64> {
        self.checked.map(|time| time.elapsed().as_secs())
    }

    pub fn fresh_ip(&self) -> Option<IpAddr> {
        self.checked
            .filter(|time| time.elapsed() < Duration::from_secs(5))?;
        self.ip
    }

    pub fn current_ip(&self, epoch: u64) -> Option<IpAddr> {
        (self.epoch == epoch).then_some(())?;
        self.fresh_ip()
    }

    pub(super) fn verified_interface(
        &self,
        expected: IpAddr,
        epoch: u64,
        armed: Instant,
    ) -> Option<u64> {
        if self.checked.is_some_and(|checked| checked >= armed)
            && self.previous_match.is_some_and(|checked| checked >= armed)
            && self.confirmations >= 2
            && self.current_ip(epoch) == Some(expected)
        {
            self.interface_id
        } else {
            None
        }
    }
}

#[derive(Clone)]
pub(super) struct ProbeTarget {
    pub(super) adapter: String,
    pub(super) expected: IpAddr,
}

pub fn watch_ip(
    network: Arc<platform::NetworkEvents>,
    cancelled: Arc<std::sync::atomic::AtomicBool>,
) -> (Arc<Mutex<Observation>>, JoinHandle<()>) {
    watch_probe(network, None, cancelled)
}

pub(super) fn watch_probe(
    network: Arc<platform::NetworkEvents>,
    target: Option<ProbeTarget>,
    cancelled: Arc<std::sync::atomic::AtomicBool>,
) -> (Arc<Mutex<Observation>>, JoinHandle<()>) {
    use std::sync::atomic::Ordering;
    let observation = Arc::new(Mutex::new(Observation::default()));
    let shared = observation.clone();
    let worker = thread::spawn(move || {
        let mut endpoint = 0usize;
        let mut fence = None;
        while !cancelled.load(Ordering::Acquire) {
            let epoch = network.signal.versions().0;
            if network.signal.is_suspended() {
                network
                    .signal
                    .wait_network(epoch, Duration::from_secs(2), &cancelled);
                continue;
            }
            let (ip, interface_id) = probe(target.as_ref(), endpoint, &mut fence);
            endpoint = endpoint.wrapping_add(1);
            if cancelled.load(Ordering::Acquire) {
                break;
            }
            // A request which overlapped a change cannot authorize the new network.
            if network.signal.versions().0 != epoch {
                continue;
            }
            let confirmations = {
                let mut previous = shared.lock().unwrap();
                let consecutive = ip.is_some()
                    && previous.epoch == epoch
                    && previous.ip == ip
                    && previous.interface_id == interface_id
                    && previous.fresh_ip().is_some();
                let confirmations = if consecutive {
                    previous.confirmations.saturating_add(1)
                } else if ip.is_some() {
                    1
                } else {
                    0
                };
                let previous_match = if consecutive { previous.checked } else { None };
                *previous = Observation {
                    ip,
                    checked: Some(Instant::now()),
                    epoch,
                    interface_id,
                    confirmations,
                    previous_match,
                };
                confirmations
            };
            network.signal.wake();
            let delay = if target
                .as_ref()
                .is_some_and(|target| ip == Some(target.expected))
                && confirmations == 1
            {
                Duration::from_millis(150)
            } else {
                Duration::from_secs(2)
            };
            network.signal.wait_network(epoch, delay, &cancelled);
        }
    });
    (observation, worker)
}

fn probe(
    target: Option<&ProbeTarget>,
    endpoint: usize,
    fence: &mut Option<platform::ProbeFence>,
) -> (Option<IpAddr>, Option<u64>) {
    let selected = match target {
        Some(target) => {
            let adapter = platform::adapters().ok().and_then(|list| {
                list.into_iter()
                    .find(|adapter| adapter.id == target.adapter)
            });
            let Some(adapter) = adapter else {
                return (None, None);
            };
            let Some(source) = adapter.source(target.expected.is_ipv4()) else {
                return (None, None);
            };
            if !fence.as_ref().is_some_and(|fence| {
                fence.interface_id == adapter.interface_id && fence.ipv4 == source.is_ipv4()
            }) {
                *fence = None;
                match platform::ProbeFence::new(adapter.interface_id, source.is_ipv4()) {
                    Ok(policy) => *fence = Some(policy),
                    Err(_) => return (None, None),
                }
            }
            Some((adapter, source))
        }
        None => None,
    };
    let mut builder = reqwest::blocking::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .pool_max_idle_per_host(0)
        .redirect(reqwest::redirect::Policy::none());
    let urls = match target.map(|target| target.expected.is_ipv4()) {
        Some(true) => ["https://api.ipify.org", "https://checkip.amazonaws.com"],
        Some(false) => ["https://api6.ipify.org", "https://api64.ipify.org"],
        None => ["https://api64.ipify.org", "https://api64.ipify.org"],
    };
    if let Some((_, source)) = &selected {
        builder = builder.local_address(*source);
    }
    let ip = (|| {
        let response = builder
            .build()
            .ok()?
            .get(urls[endpoint % urls.len()])
            .send()
            .ok()?
            .error_for_status()
            .ok()?;
        if let Some((adapter, source)) = &selected {
            let destination = response.remote_addr()?.ip();
            if !platform::route_matches(*source, destination, adapter) {
                return None;
            }
        }
        let ip: IpAddr = response.text().ok()?.trim().parse().ok()?;
        if target.is_some_and(|target| target.expected.is_ipv4() != ip.is_ipv4()) {
            return None;
        }
        Some(ip)
    })();
    (ip, selected.map(|(adapter, _)| adapter.interface_id))
}

pub fn capture_adapter_ip(
    adapter: String,
    preferred: Option<IpAddr>,
) -> mpsc::Receiver<Result<IpAddr, String>> {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let expected = preferred.unwrap_or_else(|| "192.0.2.1".parse().unwrap());
        let target = ProbeTarget {
            adapter: adapter.clone(),
            expected,
        };
        let mut fence = None;
        let found = probe(Some(&target), 0, &mut fence).0.or_else(|| {
            if preferred.is_none() {
                probe(
                    Some(&ProbeTarget {
                        adapter,
                        expected: "2001:db8::1".parse().unwrap(),
                    }),
                    0,
                    &mut fence,
                )
                .0
            } else {
                None
            }
        });
        drop(fence);
        let _ = sender.send(
            found.ok_or_else(|| "Could not determine the IP through the selected adapter.".into()),
        );
    });
    receiver
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_ip_is_unavailable() {
        let ip = "203.0.113.12".parse().unwrap();
        let mut observation = Observation {
            ip: Some(ip),
            checked: Some(Instant::now()),
            ..Observation::default()
        };
        assert_eq!(observation.fresh_ip(), Some(ip));
        observation.checked = Some(Instant::now() - Duration::from_secs(6));
        assert_eq!(observation.fresh_ip(), None);
    }

    #[test]
    fn verification_requires_two_fresh_matches_in_current_network_epoch() {
        let ip = "203.0.113.12".parse().unwrap();
        let armed = Instant::now() - Duration::from_secs(1);
        let mut sample = Observation {
            ip: Some(ip),
            checked: Some(Instant::now()),
            epoch: 5,
            interface_id: Some(42),
            confirmations: 1,
            previous_match: None,
        };
        assert_eq!(sample.verified_interface(ip, 5, armed), None);
        sample.confirmations = 2;
        sample.previous_match = Some(armed);
        assert_eq!(sample.verified_interface(ip, 5, armed), Some(42));
        assert_eq!(sample.verified_interface(ip, 6, armed), None);
        sample.previous_match = Some(armed - Duration::from_millis(1));
        assert_eq!(sample.verified_interface(ip, 5, armed), None);
    }
}

use super::{
    config::Profile,
    ip_monitor::{self, Observation, ProbeTarget},
};
use crate::platform;
use std::{
    net::IpAddr,
    sync::{mpsc, Arc, Mutex},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Status {
    Checking,
    Allowed,
    Blocked,
    Error(String),
    Stopped,
}

pub struct Guard {
    status: Arc<Mutex<Status>>,
    revocation_us: Arc<Mutex<Option<u64>>>,
    stop: Option<mpsc::Sender<StopRequest>>,
    worker: Option<JoinHandle<()>>,
    probe_worker: Option<JoinHandle<()>>,
    path_worker: Option<JoinHandle<()>>,
    observation: Arc<Mutex<Observation>>,
    network: Arc<platform::NetworkEvents>,
    cancelled: Arc<std::sync::atomic::AtomicBool>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StopRequest {
    Disable,
    Exit,
}

impl Guard {
    pub fn start(profile: Profile, network: Arc<platform::NetworkEvents>) -> Self {
        let status = Arc::new(Mutex::new(Status::Checking));
        let shared_status = status.clone();
        let revocation_us = Arc::new(Mutex::new(None));
        let shared_revocation = revocation_us.clone();
        let cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let target = ProbeTarget {
            adapter: profile.adapter.clone(),
            expected: profile.ip.trim().parse().expect("validated IP"),
        };
        let (observation, probe_worker) =
            ip_monitor::watch_probe(network.clone(), Some(target), cancelled.clone());
        let probe = observation.clone();
        let events = network.clone();
        let originals = profile.apps.clone();
        let path_cancelled = cancelled.clone();
        let path_events = network.clone();
        let (updates, paths) = mpsc::channel();
        let path_worker = thread::spawn(move || {
            use std::sync::atomic::Ordering;
            let mut reported: Vec<std::path::PathBuf> = Vec::new();
            while !path_cancelled.load(Ordering::Acquire) {
                let mut discovered = Vec::new();
                for original in &originals {
                    for candidate in platform::version_candidates(original) {
                        if !reported
                            .iter()
                            .any(|known| platform::same_path(known, &candidate))
                        {
                            reported.push(candidate.clone());
                            discovered.push(candidate);
                        }
                    }
                }
                if !discovered.is_empty() {
                    if updates.send(discovered).is_err() {
                        break;
                    }
                    path_events.signal.wake();
                }
                let epoch = path_events.signal.versions().0;
                path_events
                    .signal
                    .wait_network(epoch, Duration::from_millis(250), &path_cancelled);
            }
        });
        let (stop, receiver) = mpsc::channel();
        let worker = thread::spawn(move || {
            run(
                profile,
                probe,
                events,
                shared_status,
                shared_revocation,
                receiver,
                paths,
            )
        });
        Self {
            status,
            revocation_us,
            stop: Some(stop),
            worker: Some(worker),
            probe_worker: Some(probe_worker),
            path_worker: Some(path_worker),
            observation,
            network,
            cancelled,
        }
    }

    pub fn status(&self) -> Status {
        let status = self.status.lock().unwrap().clone();
        if status != Status::Stopped
            && self
                .worker
                .as_ref()
                .is_some_and(|worker| worker.is_finished())
        {
            return Status::Error("Protection worker terminated unexpectedly".into());
        }
        status
    }
    pub fn revocation_us(&self) -> Option<u64> {
        *self.revocation_us.lock().unwrap()
    }
    pub fn observation(&self) -> (Option<IpAddr>, Option<u64>) {
        let sample = self.observation.lock().unwrap();
        (
            sample.current_ip(self.network.signal.versions().0),
            sample.seconds_since_check(),
        )
    }
    pub fn stop(&self) {
        self.request_stop(StopRequest::Disable);
    }

    pub fn stop_and_close_apps(&self) {
        self.request_stop(StopRequest::Exit);
    }

    fn request_stop(&self, request: StopRequest) {
        if let Some(stop) = &self.stop {
            let _ = stop.send(request);
            self.network.signal.wake();
        }
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.cancelled
            .store(true, std::sync::atomic::Ordering::Release);
        self.stop.take();
        self.network.signal.wake();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        if let Some(worker) = self.path_worker.take() {
            let _ = worker.join();
        }
        if let Some(worker) = self.probe_worker.take() {
            let _ = worker.join();
        }
    }
}

fn run(
    mut profile: Profile,
    observation: Arc<Mutex<Observation>>,
    network: Arc<platform::NetworkEvents>,
    status: Arc<Mutex<Status>>,
    revocation_us: Arc<Mutex<Option<u64>>>,
    stop: mpsc::Receiver<StopRequest>,
    paths: mpsc::Receiver<Vec<std::path::PathBuf>>,
) {
    let expected = profile.ip.trim().parse::<IpAddr>().expect("validated IP");
    let mut system = platform::ProcessTerminator::new();
    let mut tracked = Vec::new();
    let mut filter_apps = profile.apps.clone();
    let mut policy: Option<platform::Policy> = None;
    let mut filter_error = None;
    let mut next_retry = Instant::now();
    let mut armed = Instant::now();
    let mut allowed_epoch = None;
    let mut legacy_block = false;
    let mut legacy_clean = false;
    let mut stopping = None;
    let mut last_terminate = Instant::now() - Duration::from_secs(1);
    let mut process_epoch = network.signal.process_epoch();
    loop {
        let (epoch, wake) = network.signal.versions();
        match stop.try_recv() {
            Ok(request) => {
                if stopping != Some(StopRequest::Exit) {
                    stopping = Some(request);
                }
                next_retry = Instant::now();
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                if let Some(engine) = policy.as_mut() {
                    let _ = engine.block();
                }
                if policy.is_none() {
                    let _ = platform::set_fallback_block(&filter_apps, true);
                }
                system.terminate(&profile.apps);
                return;
            }
            Err(mpsc::TryRecvError::Empty) => {}
        }
        if let Some(request) = stopping {
            if Instant::now() >= next_retry {
                let clear = (|| {
                    if let Some(engine) = policy.as_mut() {
                        engine.block()?;
                    }
                    allowed_epoch = None;
                    if request == StopRequest::Exit {
                        system.terminate_and_confirm(&profile.apps)?;
                        if !legacy_clean {
                            platform::set_fallback_block(&filter_apps, false)?;
                            legacy_clean = true;
                        }
                    }
                    match policy.as_mut() {
                        Some(engine) => engine.disarm(),
                        None => platform::remove_blocks(&filter_apps),
                    }?;
                    if !legacy_clean {
                        platform::set_fallback_block(&filter_apps, false)?;
                        legacy_clean = true;
                    }
                    Ok(())
                })();
                match clear {
                    Ok(()) => {
                        *status.lock().unwrap() = Status::Stopped;
                        return;
                    }
                    Err(error) => {
                        *status.lock().unwrap() = Status::Error(error);
                        next_retry = Instant::now() + Duration::from_secs(2);
                    }
                }
            }
            network.signal.wait(wake, Duration::from_millis(100));
            continue;
        }
        // Install persistent default-deny filters before any permits can exist.
        if policy.is_none() && Instant::now() >= next_retry {
            match platform::Policy::arm(&filter_apps) {
                Ok(new_policy) => {
                    policy = Some(new_policy);
                    armed = Instant::now();
                    filter_error = None;
                }
                Err(error) => {
                    filter_error = Some(error);
                    if !legacy_block {
                        legacy_block = platform::set_fallback_block(&filter_apps, true).is_ok();
                    }
                    next_retry = Instant::now() + Duration::from_secs(2);
                }
            }
        }
        // Older versions left named Windows Firewall rules. Remove them only after the WFP block exists.
        if policy.is_some()
            && !legacy_clean
            && allowed_epoch.is_none()
            && Instant::now() >= next_retry
        {
            match platform::set_fallback_block(&filter_apps, false) {
                Ok(()) => {
                    legacy_clean = true;
                    legacy_block = false;
                    filter_error = None;
                }
                Err(error) => {
                    filter_error = Some(error);
                    next_retry = Instant::now() + Duration::from_secs(2);
                }
            }
        }
        let verified = if network.error.is_none()
            && !network.signal.is_suspended()
            && legacy_clean
            && !profile.adapter.is_empty()
        {
            observation
                .lock()
                .unwrap()
                .verified_interface(expected, epoch, armed)
        } else {
            None
        };
        let mut blocked = true;
        if let Some(engine) = policy.as_mut() {
            if allowed_epoch.is_some()
                && (allowed_epoch != verified.map(|interface_id| (epoch, interface_id))
                    || network.signal.versions().0 != epoch)
            {
                let started = Instant::now();
                match engine.block() {
                    Ok(()) => {
                        allowed_epoch = None;
                        *revocation_us.lock().unwrap() = Some(started.elapsed().as_micros() as u64);
                    }
                    Err(error) => {
                        filter_error = Some(error);
                        if !legacy_block {
                            legacy_block = platform::set_fallback_block(&filter_apps, true).is_ok();
                        }
                        legacy_clean = false;
                    }
                }
            }
            if let Some(interface_id) = verified {
                if legacy_clean && network.signal.versions().0 == epoch {
                    if allowed_epoch != Some((epoch, interface_id)) && Instant::now() >= next_retry
                    {
                        match engine.allow(interface_id, expected.is_ipv4()) {
                            Ok(()) => {
                                allowed_epoch = Some((epoch, interface_id));
                                filter_error = None;
                            }
                            Err(error) => {
                                filter_error = Some(error);
                                allowed_epoch = None;
                                next_retry = Instant::now() + Duration::from_secs(2);
                            }
                        }
                    }
                    blocked = allowed_epoch != Some((epoch, interface_id))
                        || network.signal.versions().0 != epoch;
                }
            }
            if blocked && allowed_epoch.is_some() {
                let started = Instant::now();
                match engine.block() {
                    Ok(()) => {
                        allowed_epoch = None;
                        *revocation_us.lock().unwrap() = Some(started.elapsed().as_micros() as u64);
                    }
                    Err(error) => {
                        filter_error = Some(error);
                        if !legacy_block {
                            legacy_block = platform::set_fallback_block(&filter_apps, true).is_ok();
                        }
                        legacy_clean = false;
                    }
                }
            }
        }
        let current_process_epoch = network.signal.process_epoch();
        let pending_updates: Vec<_> = paths
            .try_iter()
            .flatten()
            .filter(|candidate| {
                !filter_apps
                    .iter()
                    .any(|existing| platform::same_path(existing, candidate))
            })
            .collect();
        if !pending_updates.is_empty()
            || current_process_epoch != process_epoch
            || last_terminate.elapsed() >= Duration::from_millis(if blocked { 75 } else { 250 })
        {
            system.observe(&profile.apps);
            let current = system.tracked();
            if current != tracked || !pending_updates.is_empty() {
                if let Err(error) = platform::journal_processes(&current) {
                    filter_error = Some(format!("Cannot journal protected processes: {error}"));
                } else {
                    let mut discovered: Vec<_> = current
                        .iter()
                        .map(|process| process.executable())
                        .filter(|path| {
                            platform::is_executable(path)
                                && profile.apps.iter().any(|root| {
                                    platform::is_app_helper(root, path)
                                        || platform::is_version_replacement(root, path)
                                        || platform::package_family_name(root)
                                            .zip(platform::package_family_name(path))
                                            .is_some_and(|(first, second)| {
                                                first.eq_ignore_ascii_case(&second)
                                            })
                                })
                                && !filter_apps
                                    .iter()
                                    .any(|existing| platform::same_path(existing, path))
                        })
                        .map(|path| path.to_owned())
                        .collect();
                    discovered.extend(pending_updates);
                    discovered.sort_by_key(|path| path.to_string_lossy().to_lowercase());
                    discovered.dedup_by(|first, second| platform::same_path(first, second));
                    if !discovered.is_empty() {
                        let replacements: Vec<_> = discovered
                            .iter()
                            .filter(|path| {
                                profile
                                    .apps
                                    .iter()
                                    .any(|root| platform::is_version_replacement(root, path))
                            })
                            .cloned()
                            .collect();
                        if !replacements.is_empty() {
                            profile.apps.extend(replacements);
                            if let Err(error) = platform::journal_active_profile(&profile) {
                                if let Some(engine) = policy.as_mut() {
                                    let _ = engine.block();
                                }
                                system.terminate_observed();
                                *status.lock().unwrap() = Status::Error(format!(
                                    "Cannot journal updated applications: {error}"
                                ));
                                return;
                            }
                        }
                        let extension = if let Some(engine) = policy.as_mut() {
                            engine.extend(&discovered).and_then(|()| {
                                if let Some((verified_epoch, interface)) = allowed_epoch {
                                    if network.signal.versions().0 == verified_epoch {
                                        return engine.allow(interface, expected.is_ipv4());
                                    }
                                }
                                allowed_epoch = None;
                                blocked = true;
                                Ok(())
                            })
                        } else {
                            Ok(())
                        };
                        match extension {
                            Ok(()) => {
                                filter_apps.extend(discovered);
                            }
                            Err(error) => {
                                filter_error = Some(error);
                                allowed_epoch = None;
                                blocked = true;
                            }
                        }
                    }
                    tracked = current;
                }
            }
            if blocked {
                system.terminate_observed();
            }
            last_terminate = Instant::now();
        }
        process_epoch = current_process_epoch;
        let next_status = if let Some(error) = &network.error {
            Status::Error(error.clone())
        } else if let Some(error) = &filter_error {
            Status::Error(error.clone())
        } else if profile.adapter.is_empty() {
            Status::Error(
                "Select a trusted VPN adapter in this profile. Protection remains blocked.".into(),
            )
        } else if !blocked {
            Status::Allowed
        } else if policy.is_some() {
            Status::Blocked
        } else {
            Status::Checking
        };
        *status.lock().unwrap() = next_status;
        network.signal.wait(
            wake,
            if blocked {
                Duration::from_millis(75)
            } else {
                Duration::from_millis(250)
            },
        );
    }
}

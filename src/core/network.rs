use std::{
    net::IpAddr,
    sync::{Condvar, Mutex},
    time::Duration,
};

#[derive(Clone, Debug)]
pub struct Adapter {
    pub id: String,
    pub name: String,
    pub description: String,
    pub interface_id: u64,
    pub up: bool,
    pub addresses: Vec<IpAddr>,
}

impl Adapter {
    pub fn source(&self, ipv4: bool) -> Option<IpAddr> {
        self.up.then_some(())?;
        self.addresses
            .iter()
            .copied()
            .find(|ip| ip.is_ipv4() == ipv4)
    }
}

#[derive(Default)]
struct SignalState {
    epoch: u64,
    wake: u64,
    process_epoch: u64,
    suspended: bool,
}

pub struct Signal {
    state: Mutex<SignalState>,
    changed: Condvar,
}
impl Signal {
    pub fn process_epoch(&self) -> u64 {
        self.state.lock().unwrap().process_epoch
    }
    pub fn process_started(&self) {
        let mut state = self.state.lock().unwrap();
        state.process_epoch = state.process_epoch.wrapping_add(1);
        state.wake = state.wake.wrapping_add(1);
        self.changed.notify_all();
    }
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new(SignalState::default()),
            changed: Condvar::new(),
        }
    }
    pub fn versions(&self) -> (u64, u64) {
        let state = self.state.lock().unwrap();
        (state.epoch, state.wake)
    }
    pub fn is_suspended(&self) -> bool {
        self.state.lock().unwrap().suspended
    }

    pub fn power_transition(&self, suspended: bool) {
        let mut state = self.state.lock().unwrap();
        state.suspended = suspended;
        state.epoch = state.epoch.wrapping_add(1);
        state.wake = state.wake.wrapping_add(1);
        self.changed.notify_all();
    }
    pub fn network_changed(&self) {
        let mut state = self.state.lock().unwrap();
        state.epoch = state.epoch.wrapping_add(1);
        state.wake = state.wake.wrapping_add(1);
        self.changed.notify_all();
    }
    pub fn wake(&self) {
        let mut state = self.state.lock().unwrap();
        state.wake = state.wake.wrapping_add(1);
        self.changed.notify_all();
    }
    pub fn wait(&self, wake: u64, timeout: Duration) {
        let state = self.state.lock().unwrap();
        let _unused = self
            .changed
            .wait_timeout_while(state, timeout, |state| state.wake == wake)
            .unwrap();
    }
    pub fn wait_network(
        &self,
        epoch: u64,
        timeout: Duration,
        cancelled: &std::sync::atomic::AtomicBool,
    ) {
        let state = self.state.lock().unwrap();
        let _unused = self
            .changed
            .wait_timeout_while(state, timeout, |state| {
                state.epoch == epoch && !cancelled.load(std::sync::atomic::Ordering::Acquire)
            })
            .unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sleep_and_resume_invalidate_network_observations() {
        let signal = Signal::new();
        let epoch = signal.versions().0;
        signal.power_transition(true);
        assert!(signal.is_suspended());
        assert_eq!(signal.versions().0, epoch + 1);
        signal.power_transition(false);
        assert!(!signal.is_suspended());
        assert_eq!(signal.versions().0, epoch + 2);
    }
    #[test]
    fn network_and_process_events_have_independent_versions() {
        let signal = Signal::new();
        let before = signal.versions();
        signal.process_started();
        assert_eq!(signal.versions().0, before.0);
        assert_eq!(signal.process_epoch(), 1);
        signal.network_changed();
        assert_eq!(signal.versions().0, before.0 + 1);
        assert!(signal.versions().1 > before.1);
    }
}

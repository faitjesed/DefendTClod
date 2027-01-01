// Test builds use independent SCM, registry, ETW and firewall namespaces.
#[cfg(not(feature = "integration-test"))]
const PRODUCT_NAMESPACE: &str = "DefendTClod";
#[cfg(feature = "integration-test")]
const PRODUCT_NAMESPACE: &str = "DefendTClod-Test";

mod desktop;
mod instance;
mod legacy_firewall;
mod network;
mod process_events;
mod processes;
mod tray;
mod wfp;

pub(crate) use desktop::*;
pub(crate) use instance::{acquire, show_message};
pub(crate) use legacy_firewall::{reset_own_rules, set_fallback_block, Notifications};
pub(crate) use network::{adapters, route_matches, NetworkEvents};
pub(crate) use process_events::ProcessEvents;
pub(crate) use processes::{
    find_claude, is_app_helper, same_path, watch_processes, ProcessSnapshot, ProcessTerminator,
    TrackedProcess,
};
pub(crate) use tray::Tray;
pub(crate) use wfp::{remove_blocks, Policy, ProbeFence};

mod service;
pub(crate) use service::{
    dispatch as dispatch_service, journal_active_profile, journal_processes,
    recover as recover_service, reset as reset_service, uninstall as uninstall_service,
    ServiceGuard,
};

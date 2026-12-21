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
    find_claude, same_path, watch_processes, ProcessSnapshot, ProcessTerminator,
};
pub(crate) use tray::Tray;
pub(crate) use wfp::{remove_blocks, Policy, ProbeFence};

mod ui;

use crate::{
    core::{
        config::Config,
        ip_monitor::{self, Observation},
        network::Adapter,
        protection::{Guard, Status},
    },
    platform,
};
use eframe::egui;
use std::{
    net::IpAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
};
struct App {
    config: Config,
    config_path: PathBuf,
    observation: Arc<Mutex<Observation>>,
    network: Arc<platform::NetworkEvents>,
    process_events: Result<platform::ProcessEvents, String>,
    adapters: Vec<Adapter>,
    adapter_epoch: u64,
    ip_capture: Option<(
        usize,
        String,
        std::sync::mpsc::Receiver<Result<IpAddr, String>>,
    )>,
    processes: Arc<Mutex<platform::ProcessSnapshot>>,
    guard: Option<Guard>,
    message: String,
    last_status: Option<Status>,
    page: ui::Page,
    events: Vec<ui::ActivityEvent>,
    activity_filter: ui::ActivityFilter,
    last_observed_ip: Option<Option<IpAddr>>,
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        ui::configure(&cc.egui_ctx);
        let config_path = platform::profiles_path();
        let (config, message) = Config::load(&config_path);
        let network = platform::NetworkEvents::start();
        let process_events = platform::ProcessEvents::start(network.signal.clone());
        let observation = ip_monitor::watch_ip(network.clone());
        let adapters = platform::adapters().unwrap_or_default();
        let adapter_epoch = network.signal.versions().0;
        let mut app = Self {
            config,
            config_path,
            observation,
            network,
            process_events,
            adapters,
            adapter_epoch,
            ip_capture: None,
            processes: platform::watch_processes(),
            guard: None,
            message,
            last_status: None,
            page: ui::Page::Overview,
            activity_filter: ui::ActivityFilter::All,
            last_observed_ip: None,
            events: vec![ui::ActivityEvent::startup()],
        };
        if app.config.enabled {
            app.start();
        }
        app
    }

    fn save(&mut self) -> bool {
        let result = self.config.save(&self.config_path);
        if let Err(error) = result {
            self.message = format!("Could not save profiles: {error}");
            return false;
        }
        true
    }

    fn start(&mut self) {
        if self.ip_capture.is_some() {
            self.message = "Wait for the current adapter IP check to finish.".into();
            return;
        }
        let profile = self.config.profiles[self.config.selected].clone();
        if profile.ip.trim().parse::<IpAddr>().is_err() || profile.apps.is_empty() {
            self.message = "Enter a valid public IP and choose at least one EXE file.".into();
            return;
        }
        if profile.adapter.is_empty() && !self.config.enabled {
            self.page = ui::Page::Profiles;
            self.message = "Select a trusted VPN adapter before enabling protection.".into();
            return;
        }
        let current_exe = std::env::current_exe().ok();
        if profile.apps.iter().any(|path| {
            !platform::is_executable(path)
                || current_exe
                    .as_ref()
                    .is_some_and(|exe| platform::same_path(exe, path))
        }) {
            self.message = "Choose absolute EXE paths other than DefendTClod itself.".into();
            return;
        }
        self.config.enabled = true;
        if !self.save() {
            self.config.enabled = false;
            return;
        }
        self.message.clear();
        self.guard = Some(Guard::start(profile, self.network.clone()));
    }
}

pub fn run() -> eframe::Result<()> {
    eframe::run_native(
        "DefendTClod",
        eframe::NativeOptions {
            viewport: egui::ViewportBuilder::default()
                .with_inner_size([1024.0, 730.0])
                .with_min_inner_size([780.0, 650.0])
                .with_icon(
                    eframe::icon_data::from_png_bytes(include_bytes!(
                        "../../assets/defendtclod.png"
                    ))
                    .expect("embedded application icon"),
                ),
            ..Default::default()
        },
        Box::new(|cc| Ok(Box::new(App::new(cc)))),
    )
}

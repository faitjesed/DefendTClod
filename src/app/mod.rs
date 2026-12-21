mod ui;

use crate::{
    core::{
        config::Config,
        ip_monitor::{self, Observation},
        network::Adapter,
        protection::Status,
    },
    platform,
};
use eframe::egui;
use platform::ServiceGuard as Guard;
use std::{
    net::IpAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
};
struct App {
    tray: Option<platform::Tray>,
    exit_pending: bool,

    config: Config,
    config_path: PathBuf,
    observation: Arc<Mutex<Observation>>,
    idle_cancelled: Arc<std::sync::atomic::AtomicBool>,
    idle_worker: Option<std::thread::JoinHandle<()>>,
    process_stop: std::sync::mpsc::Sender<()>,
    process_worker: Option<std::thread::JoinHandle<()>>,
    notifications: platform::Notifications,
    network: Arc<platform::NetworkEvents>,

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
        let (config, mut message) = Config::load(&config_path);
        let tray = match platform::Tray::new(cc) {
            Ok(tray) => Some(tray),
            Err(error) => {
                if message.is_empty() {
                    message = format!("System tray unavailable: {error}");
                }
                None
            }
        };
        let network = platform::NetworkEvents::start();

        let idle_cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (observation, idle_worker) =
            ip_monitor::watch_ip(network.clone(), idle_cancelled.clone());
        let (processes, process_stop, process_worker) = platform::watch_processes();
        let adapters = platform::adapters().unwrap_or_default();
        let adapter_epoch = network.signal.versions().0;
        let mut app = Self {
            tray,
            exit_pending: false,

            config,
            config_path,
            observation,
            idle_cancelled,
            idle_worker: Some(idle_worker),
            process_stop,
            process_worker: Some(process_worker),
            notifications: platform::Notifications::default(),
            network,

            adapters,
            adapter_epoch,
            ip_capture: None,
            processes,
            guard: None,
            message,
            last_status: None,
            page: ui::Page::Overview,
            activity_filter: ui::ActivityFilter::All,
            last_observed_ip: None,
            events: vec![ui::ActivityEvent::startup()],
        };
        let migrate_active = app.config.enabled && !Guard::has_report();
        app.guard = Guard::attach();
        app.config.enabled = app.guard.is_some();
        if let Some(profile) = Guard::active_profile() {
            if let Some(index) = app
                .config
                .profiles
                .iter()
                .position(|candidate| candidate == &profile)
            {
                app.config.selected = index;
            } else {
                app.config.selected = app.config.profiles.len();
                app.config.profiles.push(profile);
            }
        }

        if migrate_active && app.guard.is_none() {
            app.start();
        } else if app.guard.is_none() {
            app.refresh_application_paths();
            app.save();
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

    fn refresh_application_paths(&mut self) {
        if self.guard.is_some() {
            return;
        }
        let mut changed = 0;
        for profile in &mut self.config.profiles {
            for app in &mut profile.apps {
                if let Some(updated) = platform::updated_executable(app) {
                    *app = updated;
                    changed += 1;
                }
            }

            let mut unique = Vec::<PathBuf>::new();
            profile.apps.retain(|path| {
                if unique.iter().any(|known| platform::same_path(known, path)) {
                    changed += 1;
                    false
                } else {
                    unique.push(path.clone());
                    true
                }
            });
        }
        if changed != 0 {
            self.message = format!("Updated {changed} application executable path(s).");
            self.save();
        }
    }
    fn start(&mut self) {
        if self.exit_pending {
            return;
        }
        if self.ip_capture.is_some() {
            self.message = "Wait for the current adapter IP check to finish.".into();
            return;
        }
        self.refresh_application_paths();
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
        if profile.apps.iter().any(|path| {
            std::fs::metadata(path).is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        }) {
            self.page = ui::Page::Profiles;
            self.message = "A protected executable is missing. Refresh application paths or select its replacement before starting protection.".into();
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
        match Guard::start(profile) {
            Ok(guard) => self.guard = Some(guard),
            Err(error) => {
                self.config.enabled = false;
                self.message = error;
                self.save();
            }
        }
    }

    fn handle_tray_exit(&mut self) {
        if self
            .tray
            .as_ref()
            .is_some_and(platform::Tray::take_exit_request)
            && !self.exit_pending
        {
            self.exit_pending = true;

            if let Some(guard) = &self.guard {
                self.message =
                    "Closing protected applications and removing protection rules…".into();
                if let Err(error) = guard.stop_and_close_apps() {
                    self.message = error;
                    self.exit_pending = false;
                }
            }
        }
    }

    fn finish_tray_exit(&mut self, ctx: &egui::Context) {
        if !self.exit_pending || self.guard.is_some() {
            return;
        }
        Guard::exit_idle();
        if let Some(tray) = &self.tray {
            tray.finish_exit();
        } else {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        self.exit_pending = false;
    }
}

impl Drop for App {
    fn drop(&mut self) {
        self.idle_cancelled
            .store(true, std::sync::atomic::Ordering::Release);
        let _ = self.process_stop.send(());
        self.network.signal.wake();
        self.notifications.stop();
        self.guard.take();
        if let Some(worker) = self.idle_worker.take() {
            let _ = worker.join();
        }
        if let Some(worker) = self.process_worker.take() {
            let _ = worker.join();
        }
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

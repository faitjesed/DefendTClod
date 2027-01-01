use super::App;
use crate::{
    core::{config::Profile, ip_monitor, protection::Status},
    platform,
};
use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, FontFamily, FontId, Frame, Layout, Margin, Rect,
    RichText, Sense, Shape, Stroke, Ui, Vec2,
};
use std::{net::IpAddr, path::PathBuf, time::Duration};

const BACKGROUND: Color32 = Color32::from_rgb(14, 19, 27);
const SIDEBAR: Color32 = Color32::from_rgb(18, 24, 34);
const SURFACE: Color32 = Color32::from_rgb(23, 31, 43);
const BORDER: Color32 = Color32::from_rgb(43, 55, 71);
const TEXT: Color32 = Color32::from_rgb(243, 244, 242);
pub const MUTED: Color32 = Color32::from_rgb(159, 174, 193);
const TEAL: Color32 = Color32::from_rgb(88, 215, 190);
const INK: Color32 = Color32::from_rgb(12, 35, 31);
const GREEN: Color32 = Color32::from_rgb(79, 228, 145);
const RED: Color32 = Color32::from_rgb(255, 108, 117);
const AMBER: Color32 = Color32::from_rgb(255, 190, 100);

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum Page {
    Overview,
    Profiles,
    Activity,
    Settings,
}

impl Page {
    fn label(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Profiles => "Profiles",
            Self::Activity => "Activity",
            Self::Settings => "Settings",
        }
    }
    fn subtitle(self) -> &'static str {
        match self {
            Self::Overview => "Connection protection",
            Self::Profiles => "Manage allowed IP addresses and applications",
            Self::Activity => "Connection and protection events for this session",
            Self::Settings => "Configure your protection preferences",
        }
    }
}

pub struct ActivityEvent {
    title: String,
    detail: String,
    color: Color32,
    time: String,
    kind: ActivityFilter,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ActivityFilter {
    All,
    Protection,
    Ip,
}

impl ActivityEvent {
    pub fn new(title: impl Into<String>, detail: impl Into<String>, color: Color32) -> Self {
        Self {
            title: title.into(),
            detail: detail.into(),
            color,
            time: platform::local_time(),
            kind: ActivityFilter::Protection,
        }
    }

    pub fn startup() -> Self {
        let mut event = Self::new(
            "DefendTClod started",
            "Connection monitor is running.",
            MUTED,
        );
        event.kind = ActivityFilter::All;
        event
    }
}

pub fn configure(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = BACKGROUND;
    visuals.window_fill = SURFACE;
    visuals.override_text_color = Some(TEXT);
    visuals.widgets.inactive.bg_fill = SURFACE;
    visuals.widgets.inactive.weak_bg_fill = SURFACE;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(33, 48, 62);
    visuals.widgets.hovered.weak_bg_fill = visuals.widgets.hovered.bg_fill;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(80, 110, 108));
    visuals.widgets.active.bg_fill = Color32::from_rgb(36, 76, 69);
    visuals.widgets.active.weak_bg_fill = visuals.widgets.active.bg_fill;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.open.bg_fill = SURFACE;
    visuals.selection.bg_fill = Color32::from_rgb(40, 100, 89);
    visuals.extreme_bg_color = BACKGROUND;
    for widget in [
        &mut visuals.widgets.inactive,
        &mut visuals.widgets.hovered,
        &mut visuals.widgets.active,
        &mut visuals.widgets.open,
    ] {
        widget.corner_radius = CornerRadius::same(7);
    }
    ctx.set_visuals(visuals);
    ctx.style_mut(|style| {
        style.spacing.item_spacing = Vec2::new(10.0, 6.0);
        style.spacing.button_padding = Vec2::new(13.0, 8.0);
        style.spacing.interact_size.y = 30.0;
        style.spacing.scroll = egui::style::ScrollStyle::solid();
        style.spacing.scroll.bar_width = 7.0;
        style.spacing.scroll.bar_inner_margin = 12.0;
        style
            .text_styles
            .insert(egui::TextStyle::Body, FontId::proportional(15.0));
        style
            .text_styles
            .insert(egui::TextStyle::Button, FontId::proportional(15.0));
        style
            .text_styles
            .insert(egui::TextStyle::Heading, FontId::proportional(24.0));
        style
            .text_styles
            .insert(egui::TextStyle::Small, FontId::proportional(12.0));
    });
    let mut fonts = egui::FontDefinitions::default();
    if let Some(data) = platform::regular_font() {
        fonts
            .font_data
            .insert("Segoe UI".into(), egui::FontData::from_owned(data).into());
        fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default()
            .insert(0, "Segoe UI".into());
    }
    if let Some(data) = platform::bold_font() {
        fonts.font_data.insert(
            "Segoe UI Bold".into(),
            egui::FontData::from_owned(data).into(),
        );
        let mut fallback = vec!["Segoe UI Bold".into()];
        fallback.extend(fonts.families[&FontFamily::Proportional].clone());
        fonts
            .families
            .insert(FontFamily::Name("bold".into()), fallback);
    } else {
        fonts.families.insert(
            FontFamily::Name("bold".into()),
            fonts.families[&FontFamily::Proportional].clone(),
        );
    }
    ctx.set_fonts(fonts);
}

fn bold(text: impl Into<String>, size: f32) -> RichText {
    RichText::new(text)
        .font(FontId::new(size, FontFamily::Name("bold".into())))
        .color(TEXT)
}
fn secondary(text: impl Into<String>) -> RichText {
    RichText::new(text).size(14.0).color(MUTED)
}
fn card() -> Frame {
    Frame::new()
        .fill(SURFACE)
        .stroke(Stroke::new(1.0_f32, BORDER))
        .corner_radius(12)
        .inner_margin(16)
}
fn primary(text: &str) -> egui::Button<'_> {
    egui::Button::new(RichText::new(text).color(INK).strong())
        .fill(TEAL)
        .stroke(Stroke::NONE)
        .min_size(Vec2::new(0.0, 36.0))
}
fn outline(text: &str) -> egui::Button<'_> {
    egui::Button::new(RichText::new(text).color(TEXT))
        .stroke(Stroke::new(1.0_f32, BORDER))
        .fill(SURFACE)
        .min_size(Vec2::new(0.0, 36.0))
}

fn shield(ui: &mut Ui, size: f32, color: Color32, check: bool) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let p = |x: f32, y: f32| rect.min + Vec2::new(x * size, y * size);
    ui.painter().add(Shape::line(
        vec![
            p(0.5, 0.1),
            p(0.87, 0.24),
            p(0.83, 0.63),
            p(0.69, 0.79),
            p(0.5, 0.9),
            p(0.31, 0.79),
            p(0.17, 0.63),
            p(0.13, 0.24),
            p(0.5, 0.1),
        ],
        Stroke::new(2.4_f32, color),
    ));
    if check {
        ui.painter().add(Shape::line(
            vec![p(0.33, 0.49), p(0.45, 0.61), p(0.68, 0.37)],
            Stroke::new(2.5_f32, color),
        ));
    }
}

fn nav_icon(ui: &Ui, rect: Rect, page: Page, color: Color32) {
    let p = |x: f32, y: f32| rect.min + Vec2::new(x * rect.width(), y * rect.height());
    let stroke = Stroke::new(1.7_f32, color);
    let painter = ui.painter();
    match page {
        Page::Overview => {
            painter.add(Shape::line(
                vec![p(0.1, 0.47), p(0.5, 0.12), p(0.9, 0.47)],
                stroke,
            ));
            painter.add(Shape::line(
                vec![p(0.2, 0.42), p(0.2, 0.88), p(0.8, 0.88), p(0.8, 0.42)],
                stroke,
            ));
            painter.add(Shape::line(
                vec![p(0.42, 0.88), p(0.42, 0.62), p(0.58, 0.62), p(0.58, 0.88)],
                stroke,
            ));
        }
        Page::Profiles => {
            painter.add(Shape::closed_line(
                vec![p(0.1, 0.35), p(0.5, 0.12), p(0.9, 0.35), p(0.5, 0.58)],
                stroke,
            ));
            painter.add(Shape::line(
                vec![p(0.1, 0.55), p(0.5, 0.78), p(0.9, 0.55)],
                stroke,
            ));
            painter.add(Shape::line(
                vec![p(0.1, 0.72), p(0.5, 0.94), p(0.9, 0.72)],
                stroke,
            ));
        }
        Page::Activity => {
            painter.add(Shape::line(
                vec![
                    p(0.05, 0.53),
                    p(0.26, 0.53),
                    p(0.4, 0.15),
                    p(0.57, 0.85),
                    p(0.71, 0.53),
                    p(0.95, 0.53),
                ],
                stroke,
            ));
        }
        Page::Settings => {
            painter.circle_stroke(rect.center(), rect.width() * 0.3, stroke);
            painter.circle_stroke(rect.center(), rect.width() * 0.1, stroke);
            for index in 0..8 {
                let a = index as f32 * std::f32::consts::TAU / 8.0;
                let v = Vec2::angled(a);
                painter.line_segment(
                    [
                        rect.center() + v * rect.width() * 0.31,
                        rect.center() + v * rect.width() * 0.43,
                    ],
                    stroke,
                );
            }
        }
    }
}

fn navigation(ui: &mut Ui, page: Page, selected: bool) -> bool {
    let (rect, response) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), 46.0), Sense::click());
    if selected || response.hovered() {
        let color = if selected {
            Color32::from_rgb(25, 55, 60)
        } else {
            SURFACE
        };
        ui.painter().rect_filled(rect, 8.0, color);
    }
    if selected {
        let marker = Rect::from_center_size(
            rect.left_center() + Vec2::new(2.0, 0.0),
            Vec2::new(3.0, 18.0),
        );
        ui.painter().rect_filled(marker, 2.0, TEAL);
    }
    let color = if selected { TEAL } else { MUTED };
    let icon_rect = Rect::from_min_size(
        rect.left_center() + Vec2::new(14.0, -11.0),
        Vec2::splat(22.0),
    );
    nav_icon(ui, icon_rect, page, color);
    ui.painter().text(
        rect.left_center() + Vec2::new(48.0, 0.0),
        Align2::LEFT_CENTER,
        page.label(),
        FontId::proportional(16.0),
        color,
    );
    response
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .clicked()
}

fn toggle(ui: &mut Ui, active: bool) -> bool {
    let (rect, response) = ui.allocate_exact_size(Vec2::new(49.0, 27.0), Sense::click());
    let color = if active {
        TEAL
    } else {
        Color32::from_rgb(65, 77, 80)
    };
    ui.painter().rect_filled(rect, 14.0, color);
    let x = if active {
        rect.right() - 13.5
    } else {
        rect.left() + 13.5
    };
    ui.painter()
        .circle_filled(egui::pos2(x, rect.center().y), 10.0, Color32::WHITE);
    response
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(if active {
            "Disable protection"
        } else {
            "Enable protection"
        })
        .clicked()
}

fn status_info(status: Option<&Status>) -> (&'static str, &'static str, Color32, Color32) {
    match status {
        Some(Status::Allowed) => (
            "Protection active",
            "Approved public IP verified",
            TEAL,
            Color32::from_rgb(20, 47, 49),
        ),
        Some(Status::Blocked) => (
            "Applications blocked",
            "Connection unverified",
            RED,
            Color32::from_rgb(47, 26, 33),
        ),
        Some(Status::Error(_)) => (
            "Protection error",
            "Check protection engine",
            RED,
            Color32::from_rgb(47, 26, 33),
        ),
        Some(_) => (
            "Checking protection",
            "Verifying connection",
            AMBER,
            Color32::from_rgb(45, 37, 25),
        ),
        None => ("Protection disabled", "Monitoring only", MUTED, SURFACE),
    }
}

fn ip_value(ui: &mut Ui, label: &str, value: &str) {
    ui.label(secondary(label));
    ui.add(
        egui::Label::new(
            RichText::new(value)
                .font(FontId::monospace(if value.len() > 19 {
                    15.0
                } else {
                    23.0
                }))
                .color(TEXT),
        )
        .wrap(),
    );
}

fn status_badge(ui: &mut Ui, label: &str, color: Color32) -> egui::Response {
    Frame::new()
        .fill(color.gamma_multiply(0.13))
        .corner_radius(6)
        .inner_margin(Margin::symmetric(8, 4))
        .show(ui, |ui| {
            ui.label(RichText::new(format!("●  {label}")).color(color).size(13.0))
        })
        .inner
}

impl App {
    fn update_status(&mut self) {
        if self.guard.is_some() {
            if let Some(active) = platform::ServiceGuard::active_profile() {
                let selected = &mut self.config.profiles[self.config.selected];
                if selected.name == active.name
                    && selected.ip == active.ip
                    && selected.adapter == active.adapter
                    && selected.apps != active.apps
                {
                    selected.apps = active.apps;
                    self.persist("Protected application paths updated by the service.");
                }
            }
        }
        if let Some(guard) = &self.guard {
            let status = guard.status();
            if self.last_status.as_ref() != Some(&status) {
                let (title, detail, color) = match &status {
                    Status::Checking => (
                        "Protection starting",
                        "Installing WFP blocks and verifying the trusted VPN.".into(),
                        AMBER,
                    ),
                    Status::Allowed => (
                        "Required IP confirmed",
                        "Protected applications are available.".into(),
                        GREEN,
                    ),
                    Status::Blocked => (
                        "Applications blocked",
                        "The required IP is unavailable or has not been confirmed.".into(),
                        RED,
                    ),
                    Status::Error(error) => ("Protection error", error.clone(), RED),
                    Status::Stopped => (
                        "Protection disabled",
                        "Protection filters have been removed.".into(),
                        MUTED,
                    ),
                };
                self.events
                    .insert(0, ActivityEvent::new(title, detail, color));
                self.events.truncate(100);
                if self.config.notifications && status == Status::Allowed {
                    self.notifications
                        .notify("Required IP restored. Protected apps are available.");
                }
                if self.config.notifications
                    && status == Status::Blocked
                    && self.last_status == Some(Status::Allowed)
                {
                    self.notifications
                        .notify("IP changed. Protected apps have been blocked.");
                }
            }
            self.last_status = Some(status.clone());
            if status == Status::Stopped {
                let recovered = guard.recovered();
                self.guard = None;
                self.config.enabled = false;
                self.persist("Protection disabled.");
                if recovered {
                    self.notifications.notify(
                        "DefendTClod recovered from a protection error. Network access restored.",
                    );
                    self.exit_pending = true;
                }
            }
        }
    }

    fn persist(&mut self, message: &str) {
        if self.save() {
            self.message = message.into();
        }
    }

    fn add_paths(&mut self, paths: Vec<PathBuf>) {
        let profile = &mut self.config.profiles[self.config.selected];
        let mut added = 0;
        for path in paths {
            if !profile
                .apps
                .iter()
                .any(|existing| platform::same_path(existing, &path))
            {
                profile.apps.push(path);
                added += 1;
            }
        }
        if added > 0 {
            self.persist("Applications saved.");
        }
    }

    fn choose_apps(&mut self) {
        if let Some(paths) = platform::choose_executables() {
            self.add_paths(paths);
        }
    }

    fn find_claude(&mut self) {
        let paths = platform::find_claude();
        if paths.is_empty() {
            self.message = "Start Claude once or add its EXE manually.".into();
        } else {
            self.add_paths(paths);
        }
    }

    fn profile_selector(&mut self, ui: &mut Ui, active: bool) {
        let previous = self.config.selected;
        let name = self.config.profiles[previous].name.clone();
        ui.add_enabled_ui(!active, |ui| {
            egui::ComboBox::from_id_salt("active-profile")
                .width(ui.available_width())
                .selected_text(name)
                .show_ui(ui, |ui| {
                    for (index, profile) in self.config.profiles.iter().enumerate() {
                        ui.selectable_value(&mut self.config.selected, index, &profile.name);
                    }
                });
        });
        if previous != self.config.selected {
            self.persist("Active profile selected.");
        }
    }

    fn status_card(&mut self, ui: &mut Ui, status: Option<&Status>) {
        let active = self.guard.is_some();
        let (title, detail, color, fill) = status_info(status);
        Frame::new()
            .fill(fill)
            .stroke(Stroke::new(
                1.0_f32,
                if active {
                    color.gamma_multiply(0.55)
                } else {
                    BORDER
                },
            ))
            .corner_radius(14)
            .inner_margin(18)
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    Frame::new()
                        .fill(color.gamma_multiply(0.12))
                        .corner_radius(12)
                        .inner_margin(7)
                        .show(ui, |ui| {
                            shield(ui, 39.0, color, status == Some(&Status::Allowed));
                        });
                    ui.add_space(7.0);
                    ui.vertical(|ui| {
                        ui.label(bold(title, 23.0));
                        ui.label(RichText::new(detail).color(MUTED).size(14.0));
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if toggle(ui, active) {
                            if let Some(guard) = &self.guard {
                                if let Err(error) = guard.stop() {
                                    self.message = error;
                                }
                                self.message = "Disabling protection…".into();
                            } else {
                                self.start();
                            }
                        }
                        ui.label(
                            RichText::new(if active { "On" } else { "Off" })
                                .size(16.0)
                                .color(TEXT),
                        );
                    });
                });
                if let Some(Status::Error(error)) = status {
                    ui.label(RichText::new(error).size(13.0).color(RED));
                }
            });
    }

    fn apps_table(&mut self, ui: &mut Ui, status: Option<&Status>) {
        let active = self.guard.is_some();
        ui.horizontal(|ui| {
            ui.label(bold("Protected applications", 20.0));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.add_enabled(!active, outline("Find Claude")).clicked() {
                    self.find_claude();
                }
                if ui
                    .add_enabled(!active, primary("+ Add application"))
                    .clicked()
                {
                    self.choose_apps();
                }
            });
        });
        ui.add_space(3.0);
        let mut remove = None;
        let apps = &self.config.profiles[self.config.selected].apps;
        let (label, color, access_help) = match status {
            Some(Status::Allowed) => (
                "Allowed",
                GREEN,
                "The required IP is confirmed. WFP permits only the trusted VPN interface.",
            ),
            Some(Status::Blocked) => (
                "Blocked",
                RED,
                "The connection is unconfirmed or changed. WFP blocks the selected executable.",
            ),
            Some(Status::Error(_)) => (
                "Error",
                RED,
                "A protection operation failed. Check the protection status for details.",
            ),
            Some(_) => (
                "Checking",
                AMBER,
                "Verifying the selected VPN and applying WFP filters.",
            ),
            None => (
                "Unprotected",
                MUTED,
                "Protection is disabled. The application can run and connect normally.",
            ),
        };
        let running: Vec<Option<bool>> = {
            let snapshot = self.processes.lock().unwrap();
            apps.iter().map(|path| snapshot.is_running(path)).collect()
        };
        Frame::new()
            .fill(SURFACE)
            .stroke(Stroke::new(1.0_f32, BORDER))
            .corner_radius(9)
            .inner_margin(1)
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.spacing_mut().item_spacing.y = 0.0;
                Frame::new()
                    .fill(Color32::from_rgb(29, 40, 54))
                    .corner_radius(CornerRadius { nw: 8, ne: 8, sw: 0, se: 0 })
                    .inner_margin(Margin::symmetric(14, 6))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            let width = ui.available_width();
                            let app_width = width * 0.43;
                            let process_width = width * 0.24;
                            ui.allocate_ui_with_layout(
                                Vec2::new(app_width, 20.0),
                                Layout::left_to_right(Align::Center),
                                |ui| {
                                    ui.set_width(app_width);
                                    ui.label(secondary("Application"));
                                },
                            );
                            ui.allocate_ui_with_layout(Vec2::new(process_width, 20.0), Layout::left_to_right(Align::Center), |ui| {
                                ui.set_width(process_width);
                                ui.label(secondary("Process")).on_hover_text("Whether the selected EXE is detected in the Windows process list.");
                            });
                            ui.label(secondary("Network access")).on_hover_text(access_help);
                        });
                    });
                if apps.is_empty() {
                    Frame::new().inner_margin(18).show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.label(bold("No applications added", 16.0));
                        ui.label(secondary("Add an executable or find Claude to protect it."));
                    });
                }
                for (index, path) in apps.iter().enumerate() {
                    let (line, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
                    ui.painter().line_segment([line.left_center(), line.right_center()], Stroke::new(1.0_f32, BORDER));
                    Frame::new()
                        .inner_margin(Margin::symmetric(14, 10))
                        .show(ui, |ui| {
                            let width = ui.available_width();
                            ui.set_min_width(width);
                            ui.horizontal(|ui| {
                                let app_width = width * 0.43;
                                let process_width = width * 0.24;
                                let filename =
                                    path.file_name().unwrap_or_default().to_string_lossy();
                                let claude = platform::is_claude(path); let title = platform::application_title(path);
                                let (icon, _) =
                                    ui.allocate_exact_size(Vec2::splat(38.0), Sense::hover());
                                let icon_color = if claude {
                                    Color32::from_rgb(193, 104, 76)
                                } else {
                                    Color32::from_rgb(43, 76, 69)
                                };
                                ui.painter().rect_filled(icon, 8.0, icon_color);
                                if claude {
                                    for i in 0..12 {
                                        let angle = i as f32 * std::f32::consts::TAU / 12.0;
                                        let v = Vec2::angled(angle);
                                        ui.painter().line_segment(
                                            [icon.center() + v * 3.0, icon.center() + v * 13.0],
                                            Stroke::new(1.6_f32, TEXT),
                                        );
                                    }
                                } else {
                                    let initials = title.chars().next().unwrap_or('A').to_uppercase().collect::<String>();
                                    ui.painter().text(icon.center(), Align2::CENTER_CENTER, initials, FontId::proportional(19.0), TEXT);
                                }
                                ui.allocate_ui_with_layout(
                                    Vec2::new((app_width - 48.0).max(65.0), 40.0),
                                    Layout::top_down(Align::Min),
                                    |ui| {
                                        ui.set_width((app_width - 48.0).max(65.0));
                                        ui.spacing_mut().item_spacing.y = 3.0;
                                        ui.add(egui::Label::new(bold(title, 15.0)).truncate())
                                            .on_hover_text(path.display().to_string());
                                        ui.add(
                                            egui::Label::new(secondary(filename.to_string()))
                                                .truncate(),
                                        )
                                        .on_hover_text(path.display().to_string());
                                    },
                                );
                                let (process_label, process_color) = match running[index] {
                                    Some(true) => ("Running", GREEN),
                                    Some(false) => ("Not detected", MUTED),
                                    None => ("Checking", AMBER),
                                };
                                ui.allocate_ui_with_layout(Vec2::new(process_width, 20.0), Layout::left_to_right(Align::Center), |ui| {
                                    ui.set_width(process_width);
                                    ui.label(RichText::new(process_label).color(process_color).size(14.0)).on_hover_text("Checked every second by matching the full executable path in Windows.");
                                });
                                status_badge(ui, label, color).on_hover_text(access_help);
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.add_enabled_ui(!active, |ui| {
                                        ui.menu_button("...", |ui| {
                                            if ui.button("Remove application").clicked() {
                                                remove = Some(index);
                                                ui.close_menu();
                                            }
                                        });
                                    });
                                });
                            });
                        });
                }
            });
        ui.label(
            RichText::new("Process: detected EXE · Network access: IP protection state")
                .color(MUTED)
                .size(12.0),
        );
        if let Some(index) = remove {
            self.config.profiles[self.config.selected]
                .apps
                .remove(index);
            self.persist("Application removed.");
        }
    }

    fn overview(&mut self, ui: &mut Ui, observed: Option<IpAddr>, status: Option<&Status>) {
        self.status_card(ui, status);
        ui.add_space(9.0);
        let allowed = self.config.profiles[self.config.selected]
            .ip
            .trim()
            .to_owned();
        let expected = allowed.parse::<IpAddr>().ok();
        let comparison = match (observed, expected) {
            (Some(a), Some(b)) if a == b => ("Matched", GREEN),
            (Some(_), Some(_)) => ("IP mismatch", RED),
            (None, _) => ("Unavailable", MUTED),
            (_, None) => ("Not configured", AMBER),
        };
        card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                let width = ui.available_width();
                let ip_width = (width - 176.0) / 2.0;
                ui.allocate_ui_with_layout(
                    Vec2::new(ip_width, 62.0),
                    Layout::top_down(Align::Min),
                    |ui| {
                        ui.set_width(ip_width);
                        ip_value(
                            ui,
                            "Current public IP",
                            &observed
                                .map(|ip| ip.to_string())
                                .unwrap_or_else(|| "Unavailable".into()),
                        );
                    },
                );
                ui.separator();
                ui.allocate_ui_with_layout(
                    Vec2::new(120.0, 62.0),
                    Layout::top_down(Align::Center),
                    |ui| {
                        ui.set_width(120.0);
                        ui.add_space(12.0);
                        status_badge(ui, comparison.0, comparison.1);
                    },
                );
                ui.separator();
                ui.allocate_ui_with_layout(
                    Vec2::new(ip_width, 62.0),
                    Layout::top_down(Align::Min),
                    |ui| {
                        ui.set_width(ip_width);
                        ip_value(
                            ui,
                            "Allowed IP",
                            if allowed.is_empty() {
                                "Not configured"
                            } else {
                                &allowed
                            },
                        );
                    },
                );
            });
        });
        ui.add_space(10.0);
        ui.label(bold("Active profile", 20.0));
        ui.horizontal(|ui| {
            let width = ui.available_width();
            ui.allocate_ui(Vec2::new((width - 118.0).max(110.0), 36.0), |ui| {
                self.profile_selector(ui, self.guard.is_some())
            });
            if ui.add(outline("Edit profile")).clicked() {
                self.page = Page::Profiles;
            }
        });
        ui.add_space(10.0);
        self.apps_table(ui, status);
    }

    fn profiles(&mut self, ui: &mut Ui, _observed: Option<IpAddr>, status: Option<&Status>) {
        let active = self.guard.is_some();
        ui.horizontal(|ui| {
            ui.label(bold("Your profiles", 20.0));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.add_enabled(!active, primary("+ New profile")).clicked() {
                    self.config.profiles.push(Profile {
                        name: "New profile".into(),
                        ..Profile::default()
                    });
                    self.config.selected = self.config.profiles.len() - 1;
                    self.persist("Profile created.");
                }
            });
        });
        ui.add_space(4.0);
        let full_width = ui.available_width();
        let list_width = (full_width * 0.29).clamp(150.0, 226.0);
        let detail_width = full_width - list_width - ui.spacing().item_spacing.x;
        let mut selected = self.config.selected;
        ui.horizontal_top(|ui| {
            ui.allocate_ui_with_layout(
                Vec2::new(list_width, 296.0),
                Layout::top_down(Align::Min),
                |ui| {
                    ui.set_width(list_width);
                    card().inner_margin(9).show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.set_min_height(280.0);
                        egui::ScrollArea::vertical()
                            .id_salt("profile-list")
                            .max_height(278.0)
                            .auto_shrink([false, true])
                            .show(ui, |ui| {
                                for (index, profile) in self.config.profiles.iter().enumerate() {
                                    let current = index == selected;
                                    let label = profile.name.clone();
                                    let button =
                                        egui::Button::new(RichText::new(label).color(if current {
                                            TEAL
                                        } else {
                                            TEXT
                                        }))
                                        .fill(if current {
                                            Color32::from_rgb(28, 63, 56)
                                        } else {
                                            SURFACE
                                        })
                                        .stroke(Stroke::new(
                                            1.0_f32,
                                            if current { TEAL } else { BORDER },
                                        ))
                                        .min_size(Vec2::new(ui.available_width(), 42.0))
                                        .wrap();
                                    if ui.add_enabled(!active || current, button).clicked()
                                        && !active
                                    {
                                        selected = index;
                                    }
                                }
                            });
                    });
                },
            );
            if selected != self.config.selected {
                self.config.selected = selected;
                self.persist("Active profile selected.");
            }
            ui.allocate_ui_with_layout(
                Vec2::new(detail_width, 296.0),
                Layout::top_down(Align::Min),
                |ui| {
                    ui.set_width(detail_width);
                    card().show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.set_min_height(270.0);
                        ui.label(bold("Profile details", 19.0));
                        let mut capture = false;
                        let mut save = false;
                        let mut remove = false;
                        ui.add_enabled_ui(!active, |ui| {
                            let profile = &mut self.config.profiles[self.config.selected];
                            ui.label(secondary("Profile name"));
                            ui.add_sized(
                                [ui.available_width(), 38.0],
                                egui::TextEdit::singleline(&mut profile.name)
                                    .vertical_align(Align::Center)
                                    .margin(Margin::symmetric(10, 7)),
                            );
                            ui.label(secondary("Allowed public IP"));
                            ui.horizontal(|ui| {
                                let width = (ui.available_width() - 135.0).max(85.0);
                                ui.add_sized(
                                    [width, 38.0],
                                    egui::TextEdit::singleline(&mut profile.ip)
                                        .hint_text("203.0.113.42")
                                        .vertical_align(Align::Center)
                                        .margin(Margin::symmetric(10, 7)),
                                );
                                capture = ui
                                    .add_enabled(
                                        !profile.adapter.is_empty() && self.ip_capture.is_none(),
                                        outline("Use current IP"),
                                    )
                                    .clicked();
                            });
                            ui.label(secondary("Trusted VPN adapter"));
                            let selected_name = self
                                .adapters
                                .iter()
                                .find(|adapter| adapter.id == profile.adapter)
                                .map(|adapter| adapter.name.clone())
                                .unwrap_or_else(|| {
                                    if profile.adapter.is_empty() {
                                        "Select a VPN adapter".into()
                                    } else {
                                        "Saved adapter unavailable".into()
                                    }
                                });
                            egui::ComboBox::from_id_salt("trusted-adapter")
                                .width(ui.available_width())
                                .selected_text(selected_name)
                                .show_ui(ui, |ui| {
                                    for adapter in &self.adapters {
                                        let name = format!(
                                            "{}{}",
                                            adapter.name,
                                            if adapter.up { "" } else { " (disconnected)" }
                                        );
                                        ui.selectable_value(
                                            &mut profile.adapter,
                                            adapter.id.clone(),
                                            name,
                                        )
                                        .on_hover_text(&adapter.description);
                                    }
                                });
                            ui.add_space(5.0);
                            ui.horizontal(|ui| {
                                remove = ui
                                    .add_enabled(
                                        self.config.profiles.len() > 1,
                                        egui::Button::new(
                                            RichText::new("Delete profile").color(RED),
                                        )
                                        .stroke(Stroke::new(1.0_f32, BORDER))
                                        .min_size(Vec2::new(0.0, 36.0)),
                                    )
                                    .clicked();
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    save = ui.add(primary("Save changes")).clicked();
                                });
                            });
                        });
                        if capture {
                            let selected = self.config.selected;
                            let profile = &self.config.profiles[selected];
                            let adapter = profile.adapter.clone();
                            let receiver = ip_monitor::capture_adapter_ip(
                                adapter.clone(),
                                profile.ip.trim().parse().ok(),
                            );
                            self.ip_capture = Some((selected, adapter, receiver));
                            self.message =
                                "Checking public IP through the selected adapter…".into();
                        }
                        if save {
                            self.persist("Profile saved.");
                        }
                        if remove {
                            self.config.profiles.remove(self.config.selected);
                            self.config.selected =
                                self.config.selected.min(self.config.profiles.len() - 1);
                            self.persist("Profile removed.");
                        }
                        if active {
                            ui.label(secondary("Turn off protection to edit this profile."));
                        }
                    });
                },
            );
        });
        ui.add_space(13.0);
        self.apps_table(ui, status);
    }
    fn activity(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            for (filter, title) in [
                (ActivityFilter::All, "All events"),
                (ActivityFilter::Protection, "Protection"),
                (ActivityFilter::Ip, "IP changes"),
            ] {
                let selected = self.activity_filter == filter;
                if ui
                    .add(if selected {
                        primary(title)
                    } else {
                        outline(title)
                    })
                    .clicked()
                {
                    self.activity_filter = filter;
                }
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui
                    .add_enabled(!self.events.is_empty(), outline("Clear history"))
                    .clicked()
                {
                    self.events.clear();
                }
            });
        });
        ui.add_space(9.0);
        card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(bold("This session", 19.0));
            let events = self
                .events
                .iter()
                .filter(|event| {
                    self.activity_filter == ActivityFilter::All
                        || event.kind == self.activity_filter
                })
                .collect::<Vec<_>>();
            if events.is_empty() {
                ui.add_space(12.0);
                ui.label(secondary("No events to display."));
                ui.add_space(12.0);
            }
            for event in events {
                ui.separator();
                ui.horizontal(|ui| {
                    let (rect, _) = ui.allocate_exact_size(Vec2::splat(35.0), Sense::hover());
                    ui.painter().circle_stroke(
                        rect.center(),
                        13.0,
                        Stroke::new(1.7_f32, event.color),
                    );
                    ui.painter().circle_filled(rect.center(), 4.0, event.color);
                    let text_width = (ui.available_width() - 92.0).max(100.0);
                    ui.allocate_ui_with_layout(
                        Vec2::new(text_width, 44.0),
                        Layout::top_down(Align::Min),
                        |ui| {
                            ui.set_width(text_width);
                            ui.label(bold(&event.title, 15.0));
                            ui.label(secondary(&event.detail));
                        },
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new(&event.time)
                                .monospace()
                                .size(13.0)
                                .color(MUTED),
                        );
                    });
                });
            }
        });
    }

    fn record_ip_change(&mut self, observed: Option<IpAddr>) {
        if self.last_observed_ip != Some(observed) {
            let event = match (self.last_observed_ip.flatten(), observed) {
                (Some(previous), Some(current)) => Some(ActivityEvent::new(
                    "Public IP changed",
                    format!("{previous} → {current}"),
                    TEAL,
                )),
                (None, Some(current)) => Some(ActivityEvent::new(
                    "Public IP detected",
                    current.to_string(),
                    TEAL,
                )),
                (Some(previous), None) => Some(ActivityEvent::new(
                    "Public IP unavailable",
                    format!("Last known IP: {previous}"),
                    AMBER,
                )),
                _ => None,
            };
            if let Some(mut event) = event {
                event.kind = ActivityFilter::Ip;
                self.events.insert(0, event);
                self.events.truncate(100);
            }
            self.last_observed_ip = Some(observed);
        }
    }

    fn export_diagnostics(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .set_file_name("defendtclod-diagnostics.txt")
            .add_filter("Text log", &["txt"])
            .save_file()
        else {
            return;
        };
        use std::fmt::Write;
        let mut output = format!(
            "DefendTClod {}\nExported: {}\n",
            env!("CARGO_PKG_VERSION"),
            platform::local_time()
        );
        let _ = writeln!(
            output,
            "Protection: {:?}\nNetwork subscription error: {:?}",
            self.guard.as_ref().map(|guard| guard.status()),
            self.network.error
        );
        let _ = writeln!(
            output,
            "Network generation: {}\nLast message: {}\n",
            self.network.signal.versions().0,
            self.message
        );
        if let Some(report) = platform::ServiceGuard::diagnostic_report() {
            let _ = writeln!(output, "Service report:\n{report}\n");
        }
        for event in self.events.iter().rev() {
            let _ = writeln!(
                output,
                "[{}] {} — {}",
                event.time, event.title, event.detail
            );
        }
        self.message = match std::fs::write(&path, output) {
            Ok(()) => "Diagnostics exported.".into(),
            Err(error) => format!("Could not export diagnostics: {error}"),
        };
    }
    fn settings(&mut self, ui: &mut Ui) {
        card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(bold("Diagnostics", 19.0));
            ui.label(secondary(
                "Export activity and the latest service report. May include IP addresses.",
            ));
            if ui.add(outline("Export diagnostic log")).clicked() {
                self.export_diagnostics();
            }
        });
        ui.add_space(12.0);
        card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(bold("Notifications", 19.0));
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(bold("Protection notifications", 15.0));
                    ui.label(secondary("Notify when the required IP changes or returns."));
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if toggle(ui, self.config.notifications) {
                        self.config.notifications = !self.config.notifications;
                        self.persist("Notification preferences saved.");
                    }
                });
            });
        });
        ui.add_space(12.0);
        card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(bold("Application behavior", 19.0));
            if ui.add_enabled(self.guard.is_none(), outline("Refresh application paths")).clicked() { self.refresh_application_paths(); }
            ui.horizontal(|ui| {
                ui.label(secondary("Public IP fallback interval"));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| { ui.label(bold("2 seconds", 15.0)); });
            });
            ui.separator();
            ui.horizontal(|ui| {
                ui.label(secondary("Process monitoring"));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {

                    {
                        status_badge(ui, "Windows service", MUTED);
                    }
                });
            });
            ui.separator();
            ui.horizontal(|ui| {
                ui.label(secondary(platform::NETWORK_EVENTS_LABEL));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if let Some(error) = &self.network.error { status_badge(ui, "Error", RED).on_hover_text(error); } else { status_badge(ui, "Listening", GREEN); }
                });
            });
            ui.separator();
            ui.horizontal(|ui| {
                ui.label(secondary("Network protection engine"));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| { ui.label(bold(platform::NETWORK_ENGINE_LABEL, 14.0)); });
            });
            ui.separator();
            ui.label(secondary("Closing or minimizing the window keeps protection running in the system tray. Exit closes protected applications and removes protection rules before quitting."));
        });
        ui.add_space(12.0);
        card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(bold("About", 19.0));
            ui.horizontal(|ui| {
                shield(ui, 43.0, TEAL, true);
                ui.vertical(|ui| {
                    ui.label(bold("DefendTClod", 17.0));
                    ui.label(secondary(format!("Version {}", env!("CARGO_PKG_VERSION"))));
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(outline("Open profiles folder")).clicked() {
                        if let Some(folder) = self.config_path.parent() {
                            let result = platform::open_directory(folder);
                            if let Err(error) = result {
                                self.message = format!("Could not open profiles folder: {error}");
                            }
                        }
                    }
                });
            });
        });
    }
}
impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        ctx.request_repaint_after(Duration::from_millis(250));
        self.handle_tray_exit();
        self.update_status();
        self.finish_tray_exit(ctx);
        if let Some((index, adapter, receiver)) = &self.ip_capture {
            match receiver.try_recv() {
                Ok(result) => {
                    if self.guard.is_none()
                        && self.config.selected == *index
                        && self
                            .config
                            .profiles
                            .get(*index)
                            .is_some_and(|profile| profile.adapter == *adapter)
                    {
                        match result {
                            Ok(ip) => {
                                self.config.profiles[*index].ip = ip.to_string();
                                self.message = "IP detected. Save the profile to apply it.".into();
                            }
                            Err(error) => {
                                self.message = error;
                            }
                        }
                    }
                    self.ip_capture = None;
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.ip_capture = None;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
            }
        }
        let epoch = self.network.signal.versions().0;
        if self.adapter_epoch != epoch {
            if let Ok(adapters) = platform::adapters() {
                self.adapters = adapters;
            }
            self.adapter_epoch = epoch;
        }
        let (observed, age) = if let Some(guard) = &self.guard {
            guard.observation()
        } else {
            let observation = self.observation.lock().unwrap();
            (
                observation.current_ip(epoch),
                observation.seconds_since_check(),
            )
        };
        if age.is_some() {
            self.record_ip_change(observed);
        }
        let status = self.guard.as_ref().map(|guard| guard.status());
        if let Some(tray) = &self.tray {
            tray.set_status(status.as_ref());
        }
        egui::SidePanel::left("navigation")
            .exact_width(195.0)
            .resizable(false)
            .frame(
                Frame::new()
                    .fill(SIDEBAR)
                    .stroke(Stroke::new(1.0_f32, BORDER))
                    .inner_margin(Margin::symmetric(12, 16)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    shield(ui, 28.0, TEAL, true);
                    ui.label(bold("DefendTClod", 17.0));
                });
                ui.add_space(30.0);
                for page in [
                    Page::Overview,
                    Page::Profiles,
                    Page::Activity,
                    Page::Settings,
                ] {
                    if navigation(ui, page, self.page == page) {
                        self.page = page;
                    }
                }
                ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
                    ui.label(
                        RichText::new(format!("Version {}", env!("CARGO_PKG_VERSION")))
                            .size(12.0)
                            .color(MUTED),
                    );
                });
            });
        egui::TopBottomPanel::bottom("connection-footer")
            .frame(
                Frame::new()
                    .fill(BACKGROUND)
                    .stroke(Stroke::new(1.0_f32, BORDER))
                    .inner_margin(Margin::symmetric(22, 8)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let (dot, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
                    ui.painter().circle_filled(
                        dot.center(),
                        4.0,
                        if observed.is_some() { GREEN } else { AMBER },
                    );
                    ui.label(secondary(if observed.is_some() {
                        "Monitoring connection"
                    } else {
                        "Waiting for connection"
                    }));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(secondary(match age {
                            Some(0..=2) => "Last checked just now".into(),
                            Some(seconds) => format!("Last checked {seconds}s ago"),
                            None => "Checking public IP…".into(),
                        }));
                    });
                });
            });
        egui::CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(BACKGROUND)
                    .inner_margin(Margin::symmetric(25, 20)),
            )
            .show(ctx, |ui| {
                ui.label(bold(self.page.label(), 33.0));
                ui.label(RichText::new(self.page.subtitle()).size(15.0).color(MUTED));
                ui.add_space(15.0);
                egui::ScrollArea::vertical()
                    .id_salt(self.page)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        match self.page {
                            Page::Overview => self.overview(ui, observed, status.as_ref()),
                            Page::Profiles => self.profiles(ui, observed, status.as_ref()),
                            Page::Activity => self.activity(ui),
                            Page::Settings => self.settings(ui),
                        }
                        if !self.message.is_empty() {
                            ui.add_space(10.0);
                            ui.label(RichText::new(&self.message).size(13.0).color(MUTED));
                        }
                    });
            });
    }
}

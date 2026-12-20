#![cfg_attr(
    all(target_os = "windows", not(debug_assertions)),
    windows_subsystem = "windows"
)]

#[cfg(not(target_os = "windows"))]
compile_error!(
    "DefendTClod currently ships with the Windows backend. macOS and Linux backends are planned."
);

#[cfg(target_os = "windows")]
mod app;
#[cfg(target_os = "windows")]
mod core;
#[cfg(target_os = "windows")]
mod platform;

#[cfg(target_os = "windows")]
fn main() -> eframe::Result<()> {
    let Some(_instance) = platform::acquire() else {
        return Ok(());
    };
    if std::env::args().any(|arg| arg == "--reset-protection") {
        let result = (|| -> Result<(), Box<dyn std::error::Error>> {
            platform::reset_own_rules().map_err(std::io::Error::other)?;
            core::config::Config::disable_after_reset(&platform::profiles_path())?;
            Ok(())
        })();
        platform::show_message(&match result {
            Ok(()) => "DefendTClod protection rules removed.".into(),
            Err(error) => format!("Could not reset protection: {error}"),
        });
        return Ok(());
    }
    app::run()
}

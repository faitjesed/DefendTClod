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
    if std::env::args().any(|arg| arg == "--service") {
        if platform::dispatch_service().is_err() {
            std::process::exit(1);
        }
        return Ok(());
    }
    if std::env::args().any(|arg| arg == "--service-recover") {
        if platform::recover_service().is_err() {
            std::process::exit(1);
        }
        return Ok(());
    }
    if std::env::args().any(|arg| arg == "--reset-protection") {
        let result = (|| -> Result<(), Box<dyn std::error::Error>> {
            platform::reset_service().map_err(std::io::Error::other)?;
            core::config::Config::disable_after_reset(&platform::profiles_path())?;
            Ok(())
        })();
        platform::show_message(&match result {
            Ok(()) => "DefendTClod protection rules removed.".into(),
            Err(error) => format!("Could not reset protection: {error}"),
        });
        return Ok(());
    }
    if std::env::args().any(|arg| arg == "--uninstall-service") {
        let Some(_instance) = platform::acquire() else {
            std::process::exit(1);
        };
        let result = (|| -> Result<(), Box<dyn std::error::Error>> {
            platform::uninstall_service().map_err(std::io::Error::other)?;
            core::config::Config::disable_after_reset(&platform::profiles_path())?;
            Ok(())
        })();
        if let Err(error) = result {
            platform::show_message(&format!("Could not uninstall DefendTClod: {error}"));
            std::process::exit(1);
        }
        return Ok(());
    }
    let Some(_instance) = platform::acquire() else {
        return Ok(());
    };
    app::run()
}

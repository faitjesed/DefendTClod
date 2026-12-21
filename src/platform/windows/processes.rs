use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
pub(super) fn normalized_path(path: &Path) -> String {
    path.to_string_lossy()
        .trim_start_matches(r"\\?\")
        .replace('/', "\\")
        .to_lowercase()
}

pub fn same_path(first: &Path, second: &Path) -> bool {
    normalized_path(first) == normalized_path(second)
}

#[derive(Default)]
pub struct ProcessSnapshot {
    paths: HashSet<String>,
    checked: Option<Instant>,
}

impl ProcessSnapshot {
    pub fn is_running(&self, path: &Path) -> Option<bool> {
        self.checked
            .filter(|time| time.elapsed() < Duration::from_secs(5))?;
        Some(self.paths.contains(&normalized_path(path)))
    }
}

pub fn watch_processes() -> (
    Arc<Mutex<ProcessSnapshot>>,
    std::sync::mpsc::Sender<()>,
    thread::JoinHandle<()>,
) {
    let snapshot = Arc::new(Mutex::new(ProcessSnapshot::default()));
    let shared = snapshot.clone();
    let (stop, receiver) = std::sync::mpsc::channel();
    let worker = thread::spawn(move || {
        let mut system = System::new();
        loop {
            system.refresh_processes_specifics(
                ProcessesToUpdate::All,
                true,
                ProcessRefreshKind::nothing().with_exe(UpdateKind::OnlyIfNotSet),
            );
            let paths = system
                .processes()
                .values()
                .filter_map(|process| process.exe().map(normalized_path))
                .collect();
            *shared.lock().unwrap() = ProcessSnapshot {
                paths,
                checked: Some(Instant::now()),
            };
            if !matches!(
                receiver.recv_timeout(Duration::from_secs(1)),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            ) {
                break;
            }
        }
    });
    (snapshot, stop, worker)
}

pub fn find_claude() -> Vec<std::path::PathBuf> {
    let system = System::new_all();
    system
        .processes()
        .values()
        .filter_map(|process| {
            let exe = process.exe()?;
            exe.file_name()?
                .eq_ignore_ascii_case("claude.exe")
                .then(|| exe.to_owned())
        })
        .collect()
}

pub struct ProcessTerminator(System);
impl ProcessTerminator {
    pub fn new() -> Self {
        Self(System::new())
    }
    pub fn terminate(&mut self, apps: &[PathBuf]) {
        let system = &mut self.0;
        system.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing().with_exe(UpdateKind::Always),
        );
        for (pid, process) in system.processes() {
            if pid.as_u32() == std::process::id() {
                continue;
            }
            if process
                .exe()
                .is_some_and(|exe| apps.iter().any(|app| same_path(app, exe)))
            {
                process.kill();
            }
        }
    }

    pub fn terminate_and_confirm(&mut self, apps: &[PathBuf]) -> Result<(), String> {
        self.terminate(apps);
        self.0.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing().with_exe(UpdateKind::Always),
        );
        for (pid, process) in self.0.processes() {
            if pid.as_u32() != std::process::id()
                && process
                    .exe()
                    .is_some_and(|exe| apps.iter().any(|app| same_path(app, exe)))
            {
                return Err(format!(
                    "Waiting for protected application to close: {}",
                    process.name().to_string_lossy()
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn windows_paths_match_by_full_path() {
        assert!(same_path(
            Path::new(r"C:\Apps\Claude.exe"),
            Path::new(r"\\?\c:\apps\claude.EXE")
        ));
        assert!(!same_path(
            Path::new(r"C:\Apps\Claude.exe"),
            Path::new(r"D:\Apps\Claude.exe")
        ));
    }

    #[test]
    fn process_snapshot_reports_exact_paths_and_expires() {
        let exe = Path::new(r"C:\Apps\Claude.exe");
        let mut snapshot = ProcessSnapshot::default();
        assert_eq!(snapshot.is_running(exe), None);
        snapshot.paths.insert(normalized_path(exe));
        snapshot.checked = Some(Instant::now());
        assert_eq!(
            snapshot.is_running(Path::new(r"c:\apps\claude.EXE")),
            Some(true)
        );
        assert_eq!(
            snapshot.is_running(Path::new(r"D:\Apps\Claude.exe")),
            Some(false)
        );
        snapshot.checked = Some(Instant::now() - Duration::from_secs(6));
        assert_eq!(snapshot.is_running(exe), None);
    }
}

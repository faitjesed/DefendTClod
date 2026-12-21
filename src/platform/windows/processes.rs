use std::{
    collections::{HashMap, HashSet},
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

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TrackedProcess {
    pid: u32,
    started: u64,
    exe: PathBuf,
}
impl TrackedProcess {
    pub fn executable(&self) -> &Path {
        &self.exe
    }
}

// A WFP executable identity applies to every instance of that binary. Only
// automatically extend the policy to helpers inside a selected app's directory.
pub fn is_app_helper(root: &Path, candidate: &Path) -> bool {
    if same_path(root, candidate) {
        return false;
    }
    let Some(directory) = root.parent() else {
        return false;
    };
    if directory.parent().is_none() {
        return false;
    }
    let directory = normalized_path(directory);
    if std::env::var_os("SystemRoot").is_some_and(|system| {
        let system = normalized_path(Path::new(&system));
        directory == system || directory.starts_with(&(system + "\\"))
    }) {
        return false;
    }
    normalized_path(candidate).starts_with(&(directory + "\\"))
}
pub struct ProcessTerminator {
    system: System,
    descendants: HashMap<sysinfo::Pid, u64>,
}
impl ProcessTerminator {
    pub fn new() -> Self {
        Self {
            system: System::new(),
            descendants: HashMap::new(),
        }
    }

    pub fn observe(&mut self, apps: &[PathBuf]) {
        self.system.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing().with_exe(UpdateKind::Always),
        );
        let processes = self.system.processes();
        self.descendants.retain(|pid, started| {
            processes
                .get(pid)
                .is_some_and(|p| p.start_time() == *started)
        });
        for (pid, process) in processes {
            if process.exe().is_some_and(|exe| {
                apps.iter().any(|app| {
                    same_path(app, exe)
                        || super::is_version_replacement(app, exe)
                        || super::package_family_name(app)
                            .zip(super::package_family_name(exe))
                            .is_some_and(|(first, second)| first.eq_ignore_ascii_case(&second))
                })
            }) {
                self.descendants.insert(*pid, process.start_time());
            }
        }
        loop {
            let before = self.descendants.len();
            for (pid, process) in processes {
                if process
                    .parent()
                    .and_then(|parent| self.descendants.get(&parent))
                    .is_some_and(|started| *started <= process.start_time())
                {
                    self.descendants.insert(*pid, process.start_time());
                }
            }
            if before == self.descendants.len() {
                break;
            }
        }
        self.descendants
            .retain(|pid, _| pid.as_u32() != std::process::id());
    }

    pub fn tracked(&self) -> Vec<TrackedProcess> {
        let mut tracked: Vec<_> = self
            .descendants
            .iter()
            .filter_map(|(pid, started)| {
                let process = self.system.process(*pid)?;
                Some(TrackedProcess {
                    pid: pid.as_u32(),
                    started: *started,
                    exe: process.exe()?.to_owned(),
                })
            })
            .collect();
        tracked.sort_by_key(|process| process.pid);
        tracked
    }

    pub fn restore(&mut self, tracked: &[TrackedProcess]) {
        self.observe(&[]);
        for entry in tracked {
            let pid = sysinfo::Pid::from_u32(entry.pid);
            if self.system.process(pid).is_some_and(|process| {
                process.start_time() == entry.started
                    && process.exe().is_some_and(|exe| same_path(exe, &entry.exe))
            }) {
                self.descendants.insert(pid, entry.started);
            }
        }
        self.observe(&[]);
    }
    pub fn terminate(&mut self, apps: &[PathBuf]) {
        self.observe(apps);
        self.terminate_observed();
    }
    pub fn terminate_observed(&mut self) {
        for pid in self.descendants.keys() {
            if let Some(process) = self.system.process(*pid) {
                process.kill();
            }
        }
    }
    pub fn terminate_and_confirm(&mut self, apps: &[PathBuf]) -> Result<(), String> {
        self.terminate(apps);
        self.observe(apps);
        for pid in self.descendants.keys() {
            if let Some(process) = self.system.process(*pid) {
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
    fn closes_fixture_process_tree() {
        use std::os::windows::process::CommandExt;
        let system_root = std::env::var_os("SystemRoot").unwrap();
        let fixture =
            std::env::temp_dir().join(format!("defendtclod-parent-{}.exe", std::process::id()));
        std::fs::copy(
            PathBuf::from(system_root).join("System32").join("cmd.exe"),
            &fixture,
        )
        .unwrap();
        let mut parent = std::process::Command::new(&fixture)
            .creation_flags(0x08000000)
            .args(["/d", "/c", "ping -n 25 127.0.0.1 > NUL"])
            .spawn()
            .unwrap();
        let mut terminator = ProcessTerminator::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            terminator.observe(&[fixture.clone()]);
            if terminator.descendants.len() >= 2 {
                break;
            }
            if Instant::now() >= deadline {
                let _ = parent.kill();
                let _ = parent.wait();
                let _ = std::fs::remove_file(&fixture);
                panic!("Fixture child was not observed");
            }
            thread::sleep(Duration::from_millis(25));
        }
        let started = Instant::now();
        let deadline = started + Duration::from_secs(5);
        while terminator
            .terminate_and_confirm(&[fixture.clone()])
            .is_err()
        {
            assert!(Instant::now() < deadline, "Fixture processes did not exit");
            thread::sleep(Duration::from_millis(10));
        }
        println!(
            "Fixture tree closed and confirmed in {:?}",
            started.elapsed()
        );
        assert!(parent.wait().is_ok());
        std::fs::remove_file(fixture).unwrap();
    }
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

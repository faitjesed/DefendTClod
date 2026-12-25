use std::{
    fs, io,
    path::{Path, PathBuf},
    process::Command,
};

pub const NETWORK_ENGINE_LABEL: &str = "Windows Filtering Platform";
pub const NETWORK_EVENTS_LABEL: &str = "Windows network events";

pub fn profiles_path() -> PathBuf {
    PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap_or_else(|| ".".into()))
        .join(super::PRODUCT_NAMESPACE)
        .join("profiles.json")
}

pub fn regular_font() -> Option<Vec<u8>> {
    fs::read(r"C:\Windows\Fonts\segoeui.ttf").ok()
}
pub fn bold_font() -> Option<Vec<u8>> {
    fs::read(r"C:\Windows\Fonts\segoeuib.ttf").ok()
}

pub fn choose_executables() -> Option<Vec<PathBuf>> {
    rfd::FileDialog::new()
        .add_filter("Windows executable", &["exe"])
        .pick_files()
}

pub fn is_executable(path: &Path) -> bool {
    path.is_absolute()
        && path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
}

fn package_directory(path: &Path) -> Option<&Path> {
    path.ancestors().find(|ancestor| {
        let Some(windows_apps) = ancestor.parent() else {
            return false;
        };
        let Some(root) = windows_apps.parent() else {
            return false;
        };
        windows_apps
            .file_name()
            .is_some_and(|name| name.eq_ignore_ascii_case("WindowsApps"))
            && (root.parent().is_none()
                || root
                    .file_name()
                    .is_some_and(|name| name.eq_ignore_ascii_case("Program Files")))
    })
}
pub fn package_family_name(path: &Path) -> Option<String> {
    let directory = package_directory(path)?;
    let (name, publisher) = package_family(directory.file_name()?.to_str()?)?;
    if publisher.len() != 13 || !publisher.bytes().all(|value| value.is_ascii_alphanumeric()) {
        return None;
    }
    Some(format!("{name}_{publisher}"))
}

// A version replacement keeps its package identity and executable-relative path,
// or the same Squirrel installation root and executable name.
pub fn is_version_replacement(original: &Path, candidate: &Path) -> bool {
    if super::same_path(original, candidate) {
        return false;
    }
    if let (Some(first), Some(second)) = (package_directory(original), package_directory(candidate))
    {
        return package_family_name(original)
            .zip(package_family_name(candidate))
            .is_some_and(|(first_name, second_name)| {
                first_name.eq_ignore_ascii_case(&second_name)
            })
            && original
                .strip_prefix(first)
                .ok()
                .zip(candidate.strip_prefix(second).ok())
                .is_some_and(|(first, second)| super::same_path(first, second));
    }
    let (Some(first), Some(second)) = (original.parent(), candidate.parent()) else {
        return false;
    };
    let (Some(first_version), Some(second_version)) = (
        first
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(app_version),
        second
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(app_version),
    ) else {
        return false;
    };
    second_version > first_version
        && first
            .parent()
            .zip(second.parent())
            .is_some_and(|(first, second)| super::same_path(first, second))
        && original
            .file_name()
            .zip(candidate.file_name())
            .is_some_and(|(first, second)| first.eq_ignore_ascii_case(second))
}
// Scan known package and Squirrel installation roots ahead of process launch. This is a
// best-effort discovery mechanism; the stable package filter handles AppContainer traffic separately.
pub fn version_candidates(path: &Path) -> Vec<PathBuf> {
    if let Some(directory) = package_directory(path) {
        let Some(root) = directory.parent() else {
            return Vec::new();
        };
        let Ok(relative) = path.strip_prefix(directory) else {
            return Vec::new();
        };
        let Ok(items) = fs::read_dir(root) else {
            return Vec::new();
        };
        return items
            .filter_map(Result::ok)
            .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
            .map(|entry| entry.path().join(relative))
            .filter(|candidate| is_version_replacement(path, candidate) && candidate.is_file())
            .collect();
    }
    let Some(directory) = path.parent() else {
        return Vec::new();
    };
    let Some(root) = directory.parent() else {
        return Vec::new();
    };
    let Some(filename) = path.file_name() else {
        return Vec::new();
    };
    if directory
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(app_version)
        .is_none()
    {
        return Vec::new();
    }
    let Ok(items) = fs::read_dir(root) else {
        return Vec::new();
    };
    items
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .map(|entry| entry.path().join(filename))
        .filter(|candidate| candidate.is_file() && is_version_replacement(path, candidate))
        .collect()
}
// Resolve only recognizable installation layouts. Never substitute an EXE
// solely because another running program happens to have the same filename.
fn updated_claude_code(path: &Path) -> Option<PathBuf> {
    let root = PathBuf::from(std::env::var_os("LOCALAPPDATA")?)
        .join(r"Claude-Data\claude_pzs8sxrjxfjjc\claude-code");
    let mut parts = path.strip_prefix(&root).ok()?.components();
    let version = parts.next()?.as_os_str().to_str()?;
    let hash = parts.next()?.as_os_str().to_str()?;
    if !parts.next()?.as_os_str().eq_ignore_ascii_case("claude.exe")
        || parts.next().is_some()
        || !claude_build_hash(hash)
    {
        return None;
    }
    let old = app_version(&format!("app-{version}"))?;
    let mut candidates = fs::read_dir(root)
        .ok()?
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .filter_map(|entry| {
            let version = app_version(&format!("app-{}", entry.file_name().to_str()?))?;
            (version >= old).then_some((version, entry.path()))
        })
        .collect::<Vec<_>>();
    candidates.sort_by(|first, second| second.0.cmp(&first.0));
    for (_, directory) in candidates {
        let matches = fs::read_dir(directory)
            .ok()?
            .filter_map(Result::ok)
            .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
            .filter(|entry| entry.file_name().to_str().is_some_and(claude_build_hash))
            .map(|entry| entry.path().join("claude.exe"))
            .filter(|candidate| candidate.is_file())
            .collect::<Vec<_>>();
        match matches.as_slice() {
            [] => continue,
            [candidate] => return Some(candidate.clone()),
            _ => return None,
        }
    }
    None
}

fn claude_build_hash(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub fn updated_executable(path: &Path) -> Option<PathBuf> {
    if path.is_file() || !is_executable(path) {
        return None;
    }
    if let Some(replacement) = updated_claude_code(path) {
        return Some(replacement);
    }
    let package_dir = path.ancestors().find(|ancestor| {
        ancestor
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|name| name.eq_ignore_ascii_case("WindowsApps"))
    });
    if let Some(directory) = package_dir {
        let identity = directory.file_name()?.to_str()?;
        let (name, publisher) = package_family(identity)?;
        let relative = path.strip_prefix(directory).ok()?;
        let mut command = Command::new(
            PathBuf::from(std::env::var_os("SystemRoot")?)
                .join(r"System32\WindowsPowerShell\v1.0\powershell.exe"),
        );
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000).args(["-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference='Stop'; Get-AppxPackage -Name $env:DTC_PACKAGE | Where-Object PublisherId -eq $env:DTC_PUBLISHER | ForEach-Object { $_.InstallLocation }"]).env("DTC_PACKAGE", name).env("DTC_PUBLISHER", publisher);
        let output = command.output().ok()?;
        if !output.status.success() {
            return None;
        }
        let locations = String::from_utf8_lossy(&output.stdout);
        let candidates: Vec<_> = locations
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(PathBuf::from)
            .filter(|candidate| {
                candidate
                    .file_name()
                    .and_then(|name| name.to_str())
                    .and_then(package_family)
                    .is_some_and(|family| family == (name, publisher))
            })
            .map(|candidate| candidate.join(relative))
            .filter(|candidate| candidate.is_file())
            .collect();
        return (candidates.len() == 1).then(|| candidates[0].clone());
    }
    // Squirrel/Electron installations retain a stable root with app-X.Y.Z folders.
    let directory = path.parent()?;
    let current = app_version(directory.file_name()?.to_str()?)?;
    let root = directory.parent()?;
    let filename = path.file_name()?;
    fs::read_dir(root)
        .ok()?
        .filter_map(Result::ok)
        .filter_map(|entry| {
            if !entry.file_type().ok()?.is_dir() {
                return None;
            }
            let version = app_version(entry.file_name().to_str()?)?;
            if version <= current {
                return None;
            }
            let candidate = entry.path().join(filename);
            candidate.is_file().then_some((version, candidate))
        })
        .max_by(|first, second| first.0.cmp(&second.0))
        .map(|(_, path)| path)
}

fn package_family(package: &str) -> Option<(&str, &str)> {
    let mut parts = package.rsplitn(5, '_');
    let publisher = parts.next()?;
    let _resource = parts.next()?;
    let _architecture = parts.next()?;
    let version = parts.next()?;
    let name = parts.next()?;
    if name.is_empty()
        || publisher.is_empty()
        || version.split('.').count() != 4
        || !version.split('.').all(|part| part.parse::<u32>().is_ok())
    {
        return None;
    }
    Some((name, publisher))
}

fn app_version(name: &str) -> Option<Vec<u32>> {
    let version = name.strip_prefix("app-")?;
    let result: Vec<u32> = version
        .split('.')
        .map(str::parse)
        .collect::<Result<_, _>>()
        .ok()?;
    (result.len() >= 3).then_some(result)
}

#[cfg(test)]
mod update_tests {
    use super::*;
    #[test]
    fn identifies_version_replacements_without_crossing_application_identity() {
        let original = Path::new(
            r"C:\Program Files\WindowsApps\OpenAI.Codex_26.1.0.0_x64__2p2nqsd0c76g0\app\ChatGPT.exe",
        );
        let updated = Path::new(
            r"C:\Program Files\WindowsApps\OpenAI.Codex_26.2.0.0_x64__2p2nqsd0c76g0\app\ChatGPT.exe",
        );
        let different = Path::new(
            r"C:\Program Files\WindowsApps\Other.App_26.2.0.0_x64__2p2nqsd0c76g0\app\ChatGPT.exe",
        );
        assert_eq!(package_family_name(original), package_family_name(updated));
        assert!(is_version_replacement(original, updated));
        assert!(!is_version_replacement(original, different));
        assert!(is_version_replacement(
            Path::new(r"C:\Apps\Claude\app-1.0.0\Claude.exe"),
            Path::new(r"C:\Apps\Claude\app-1.1.0\Claude.exe")
        ));
        assert!(!is_version_replacement(
            Path::new(r"C:\Apps\Claude\app-1.0.0\Claude.exe"),
            Path::new(r"C:\Other\app-1.1.0\Claude.exe")
        ));
    }
    #[test]
    fn resolves_only_newer_squirrel_executable_in_same_root() {
        let root =
            std::env::temp_dir().join(format!("defendtclod-update-test-{}", std::process::id()));
        let older = root.join("app-2.9.9");
        let newer = root.join("app-2.10.0");
        fs::create_dir_all(&older).unwrap();
        fs::create_dir_all(&newer).unwrap();
        let path = newer.join("Example.exe");
        fs::write(&path, b"fixture").unwrap();
        let outdated = older.join("Example.exe");
        assert_eq!(updated_executable(&outdated), Some(path.clone()));
        fs::write(&outdated, b"existing").unwrap();
        assert_eq!(updated_executable(&outdated), None);
        fs::remove_file(outdated).unwrap();
        fs::remove_file(path).unwrap();
        fs::remove_dir(older).unwrap();
        fs::remove_dir(newer).unwrap();
        fs::remove_dir(root).unwrap();
    }
    #[test]
    fn package_identity_and_numeric_version() {
        assert_eq!(
            package_family("OpenAI.Codex_26.1215.5372.0_x64__2p2nqsd0c76g0"),
            Some(("OpenAI.Codex", "2p2nqsd0c76g0"))
        );
        assert!(app_version("app-2.10.0") > app_version("app-2.9.9"));
        assert!(app_version("random").is_none());
    }
}
pub fn is_claude(path: &Path) -> bool {
    path.file_name()
        .is_some_and(|name| name.eq_ignore_ascii_case("claude.exe"))
}

pub fn application_title(path: &Path) -> String {
    if is_claude(path) {
        "Claude Desktop".into()
    } else if path
        .file_name()
        .is_some_and(|name| name.eq_ignore_ascii_case("chatgpt.exe"))
    {
        "ChatGPT".into()
    } else {
        path.file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned()
    }
}

pub fn open_directory(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)?;
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    Command::new(PathBuf::from(root).join("explorer.exe"))
        .arg(path)
        .spawn()
        .map(|_| ())
}

pub fn local_time() -> String {
    use windows_sys::Win32::{Foundation::SYSTEMTIME, System::SystemInformation::GetLocalTime};
    let mut time: SYSTEMTIME = unsafe { std::mem::zeroed() };
    unsafe {
        GetLocalTime(&mut time);
    }
    format!("{:02}:{:02}:{:02}", time.wHour, time.wMinute, time.wSecond)
}

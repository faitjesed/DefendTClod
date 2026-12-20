use std::{
    fs, io,
    path::{Path, PathBuf},
    process::Command,
};

pub const NETWORK_ENGINE_LABEL: &str = "Windows Filtering Platform";
pub const NETWORK_EVENTS_LABEL: &str = "Windows network events";
pub const PROCESS_EVENTS_LABEL: &str = "ETW + watchdog";

pub fn profiles_path() -> PathBuf {
    PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap_or_else(|| ".".into()))
        .join("DefendTClod")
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

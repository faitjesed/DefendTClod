use crate::core::{
    config::Profile,
    protection::{Guard, Status},
};
use crate::platform;
use serde::{Deserialize, Serialize};
use std::{
    net::IpAddr,
    ptr,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use windows_sys::Win32::{
    Foundation::ERROR_FILE_NOT_FOUND,
    System::{Registry::*, Services::*},
};

const NAME: &str = "DefendTClod";
const KEY: &str = r"SYSTEM\CurrentControlSet\Services\DefendTClod\Parameters";
static STOP: AtomicBool = AtomicBool::new(false);

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}
fn error(code: u32) -> String {
    std::io::Error::from_raw_os_error(code as i32).to_string()
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn next_request_id() -> Result<u64, String> {
    let last_request = read::<Request>("Request")?
        .map(|request| request.id)
        .unwrap_or_default();
    let last_report = read::<Report>("Report")?
        .map(|report| report.id)
        .unwrap_or_default();
    Ok(now()
        .max(last_request.saturating_add(1))
        .max(last_report.saturating_add(1)))
}
fn read<T: serde::de::DeserializeOwned>(name: &str) -> Result<Option<T>, String> {
    let mut buffer = vec![0u8; 256 * 1024];
    let mut size = buffer.len() as u32;
    let code = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            wide(KEY).as_ptr(),
            wide(name).as_ptr(),
            RRF_RT_REG_BINARY,
            ptr::null_mut(),
            buffer.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if code == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if code != 0 {
        return Err(error(code));
    }
    serde_json::from_slice(&buffer[..size as usize])
        .map(Some)
        .map_err(|e| e.to_string())
}
fn write<T: Serialize>(name: &str, value: &T) -> Result<(), String> {
    let data = serde_json::to_vec(value).map_err(|e| e.to_string())?;
    if data.len() > 256 * 1024 {
        return Err("Service request is too large".into());
    }
    let mut key = ptr::null_mut();
    let code = unsafe {
        use windows_sys::Win32::{
            Foundation::LocalFree,
            Security::{Authorization::*, SECURITY_ATTRIBUTES},
        };
        let mut descriptor = ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide("D:P(A;;GA;;;SY)(A;;GA;;;BA)").as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            ptr::null_mut(),
        ) == 0
        {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let code = RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            wide(KEY).as_ptr(),
            0,
            ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            &attributes,
            &mut key,
            ptr::null_mut(),
        );
        LocalFree(descriptor);
        code
    };
    if code != 0 {
        return Err(error(code));
    }
    let code = unsafe {
        let code = RegSetValueExW(
            key,
            wide(name).as_ptr(),
            0,
            REG_BINARY,
            data.as_ptr(),
            data.len() as u32,
        );
        RegCloseKey(key);
        code
    };
    if code == 0 {
        Ok(())
    } else {
        Err(error(code))
    }
}

#[derive(Clone, Serialize, Deserialize)]
enum Action {
    Start { profile: Profile, owner_pid: u32 },
    Disable,
    Exit,
}
#[derive(Clone, Serialize, Deserialize)]
struct Request {
    id: u64,
    action: Action,
}
#[derive(Clone, Serialize, Deserialize)]
struct Report {
    id: u64,
    updated: u64,
    status: Status,
    observation: (Option<IpAddr>, Option<u64>),
    recovered: bool,
}

pub struct ServiceGuard {
    created: Instant,
    id: u64,
}
impl ServiceGuard {
    pub fn start(profile: Profile) -> Result<Self, String> {
        ensure_installed()?;
        let id = next_request_id()?;
        write(
            "Request",
            &Request {
                id,
                action: Action::Start {
                    profile,
                    owner_pid: std::process::id(),
                },
            },
        )?;
        start_service()?;
        Ok(Self {
            id,
            created: Instant::now(),
        })
    }
    pub fn has_report() -> bool {
        read::<Report>("Report").ok().flatten().is_some()
    }
    pub fn exit_idle() {
        if Self::has_report() && Self::active_profile().is_none() {
            if let Ok(id) = next_request_id() {
                let _ = write(
                    "Request",
                    &Request {
                        id,
                        action: Action::Exit,
                    },
                );
            }
        }
    }
    pub fn active_profile() -> Option<Profile> {
        read::<Option<Profile>>("Active").ok().flatten().flatten()
    }
    pub fn attach() -> Option<Self> {
        let report = read::<Report>("Report").ok().flatten()?;
        if report.status == Status::Stopped && Self::active_profile().is_none() {
            return None;
        }
        Some(Self {
            id: report.id,
            created: Instant::now(),
        })
    }
    fn report(&self) -> Option<Report> {
        read::<Report>("Report")
            .ok()
            .flatten()
            .filter(|r| r.id >= self.id)
    }
    pub fn status(&self) -> Status {
        match self.report() {
            Some(r) if r.recovered => Status::Stopped,
            Some(r) if now().saturating_sub(r.updated) < 5000 => r.status,
            _ if self.created.elapsed() > Duration::from_secs(8) => Status::Error(
                "Protection service unavailable; automatic recovery may be in progress".into(),
            ),
            _ => Status::Checking,
        }
    }
    pub fn recovered(&self) -> bool {
        self.report().is_some_and(|r| r.recovered)
    }
    pub fn observation(&self) -> (Option<IpAddr>, Option<u64>) {
        self.report().map(|r| r.observation).unwrap_or_default()
    }
    pub fn stop(&self) -> Result<(), String> {
        write(
            "Request",
            &Request {
                id: next_request_id()?,
                action: Action::Disable,
            },
        )
    }
    pub fn stop_and_close_apps(&self) -> Result<(), String> {
        write(
            "Request",
            &Request {
                id: next_request_id()?,
                action: Action::Exit,
            },
        )
    }
}

fn start_service() -> Result<(), String> {
    unsafe {
        let manager = OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT);
        if manager.is_null() {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let service = OpenServiceW(
            manager,
            wide(NAME).as_ptr(),
            SERVICE_START | SERVICE_QUERY_STATUS,
        );
        CloseServiceHandle(manager);
        if service.is_null() {
            return Err("DefendTClod service is unavailable. Install the service first.".into());
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let mut status: SERVICE_STATUS = std::mem::zeroed();
            if QueryServiceStatus(service, &mut status) == 0 {
                let error = std::io::Error::last_os_error();
                CloseServiceHandle(service);
                return Err(error.to_string());
            }
            if status.dwCurrentState == SERVICE_STOP_PENDING {
                if Instant::now() >= deadline {
                    CloseServiceHandle(service);
                    return Err("Protection service is still stopping".into());
                }
                thread::sleep(Duration::from_millis(50));
                continue;
            }
            let ok = StartServiceW(service, 0, ptr::null());
            let start_error = std::io::Error::last_os_error();
            CloseServiceHandle(service);
            if ok == 0 && start_error.raw_os_error() != Some(1056) {
                return Err(start_error.to_string());
            }
            break;
        }
        Ok(())
    }
}

fn validate(profile: &Profile) -> Result<(), String> {
    let own = std::env::current_exe().map_err(|e| e.to_string())?;
    if profile.ip.trim().parse::<IpAddr>().is_err()
        || profile.adapter.is_empty()
        || profile.apps.is_empty()
        || profile
            .apps
            .iter()
            .any(|app| !platform::is_executable(app) || platform::same_path(&own, app))
    {
        return Err("Invalid protection profile".into());
    }
    Ok(())
}

// The journal is written before the first persistent filter is installed.
// A crash recovery process can therefore close the same applications first.
pub fn journal_processes(processes: &[platform::TrackedProcess]) -> Result<(), String> {
    write("Processes", &processes)
}

fn recover_locked() -> Result<(), String> {
    if let Some(profile) = read::<Option<Profile>>("Active")?.flatten() {
        let mut terminator = platform::ProcessTerminator::new();
        let tracked = read::<Vec<platform::TrackedProcess>>("Processes")?.unwrap_or_default();
        terminator.restore(&tracked);
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            match terminator.terminate_and_confirm(&profile.apps) {
                Ok(()) => break,
                Err(e) if Instant::now() >= deadline => return Err(e),
                Err(_) => thread::sleep(Duration::from_millis(75)),
            }
        }
        platform::reset_own_rules()?;
        write("Active", &Option::<Profile>::None)?;
    }
    let id = read::<Request>("Request")?
        .map(|r| r.id)
        .unwrap_or_default();
    write(
        "Report",
        &Report {
            id,
            updated: now(),
            status: Status::Stopped,
            observation: (None, None),
            recovered: true,
        },
    )
}

fn run(handle: SERVICE_STATUS_HANDLE) -> Result<(), String> {
    let _exclusive = Exclusive::acquire()?;
    // Never replay an old command following a restart or failure.
    let mut id = read::<Report>("Report")?.map(|r| r.id).unwrap_or_default();
    if read::<Option<Profile>>("Active")?.flatten().is_some() {
        recover_locked()?;
        id = read::<Report>("Report")?.map(|r| r.id).unwrap_or_default();
    }
    let network = platform::NetworkEvents::start();
    let events = platform::ProcessEvents::start(network.signal.clone());
    let mut guard: Option<Guard> = None;
    let mut owner = None;
    let mut recovering = false;
    let mut exit_service = false;
    let mut stop_deadline = None;
    loop {
        if STOP.load(Ordering::Acquire) {
            if let Some(g) = &guard {
                if stop_deadline.is_none() {
                    g.stop_and_close_apps();
                    stop_deadline = Some(Instant::now() + Duration::from_secs(20));
                }
            } else {
                return Ok(());
            }
        }
        if let Some(request) = read::<Request>("Request")?.filter(|r| r.id > id) {
            id = request.id;
            match request.action {
                Action::Start { profile, owner_pid }
                    if guard.is_none() && !STOP.load(Ordering::Acquire) =>
                {
                    validate(&profile)?;
                    owner = Some(Owner::open(owner_pid)?);
                    write("Processes", &Vec::<platform::TrackedProcess>::new())?;
                    write("Active", &Some(&profile))?;
                    guard = Some(Guard::start(profile, network.clone()));
                }
                Action::Disable => {
                    if let Some(g) = &guard {
                        g.stop();
                    }
                }
                Action::Exit => {
                    exit_service = true;
                    if let Some(g) = &guard {
                        g.stop_and_close_apps();
                    }
                }
                _ => {}
            }
        }
        let status = guard.as_ref().map(Guard::status).unwrap_or(Status::Stopped);
        let _etw_running = events.as_ref().is_ok_and(|event| event.running());
        let observation = guard.as_ref().map(Guard::observation).unwrap_or_default();
        if (matches!(status, Status::Error(_)) || owner.as_ref().is_some_and(Owner::exited))
            && !recovering
        {
            recovering = true;
            stop_deadline = Some(Instant::now() + Duration::from_secs(20));
            if let Some(g) = &guard {
                g.stop_and_close_apps();
            }
        }
        if status == Status::Stopped && guard.is_some() {
            guard.take();
            owner.take();
            write("Active", &Option::<Profile>::None)?;
            write("Processes", &Vec::<platform::TrackedProcess>::new())?;
        }
        if stop_deadline.is_some_and(|deadline| Instant::now() >= deadline)
            && status != Status::Stopped
        {
            std::process::exit(1);
        }
        let finished = status == Status::Stopped
            && (recovering || exit_service || STOP.load(Ordering::Acquire));
        if finished {
            unsafe {
                report_status(handle, SERVICE_STOP_PENDING, 0);
            }
        }
        write(
            "Report",
            &Report {
                id,
                updated: now(),
                status: status.clone(),
                observation,
                recovered: recovering && status == Status::Stopped,
            },
        )?;
        if finished {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(100));
    }
}

unsafe extern "system" fn control(code: u32) {
    if code == SERVICE_CONTROL_STOP || code == SERVICE_CONTROL_SHUTDOWN {
        STOP.store(true, Ordering::Release);
    }
}
unsafe fn report_status(handle: SERVICE_STATUS_HANDLE, state: u32, code: u32) {
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: if state == SERVICE_STOP_PENDING { 1 } else { 0 },
        dwWaitHint: if state == SERVICE_STOP_PENDING {
            10000
        } else {
            0
        },
    };
    SetServiceStatus(handle, &status);
}
unsafe extern "system" fn service_main(_: u32, _: *mut *mut u16) {
    let handle = RegisterServiceCtrlHandlerW(wide(NAME).as_ptr(), Some(control));
    if handle.is_null() {
        return;
    }
    report_status(handle, SERVICE_RUNNING, 0);
    let result = std::panic::catch_unwind(|| run(handle));
    if !matches!(result, Ok(Ok(()))) {
        std::process::exit(1);
    }
    report_status(handle, SERVICE_STOPPED, 0);
}
pub fn dispatch() -> Result<(), String> {
    let mut name = wide(NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: ptr::null_mut(),
            lpServiceProc: None,
        },
    ];
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        Err(std::io::Error::last_os_error().to_string())
    } else {
        Ok(())
    }
}

struct Owner(windows_sys::Win32::Foundation::HANDLE);
impl Owner {
    fn open(pid: u32) -> Result<Self, String> {
        let handle =
            unsafe { windows_sys::Win32::System::Threading::OpenProcess(0x00100000, 0, pid) };
        if handle.is_null() {
            return Err("The protection controller has exited".into());
        }
        Ok(Self(handle))
    }
    fn exited(&self) -> bool {
        unsafe {
            windows_sys::Win32::System::Threading::WaitForSingleObject(self.0, 0)
                != windows_sys::Win32::Foundation::WAIT_TIMEOUT
        }
    }
}
impl Drop for Owner {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}
struct Exclusive(windows_sys::Win32::Foundation::HANDLE);
impl Exclusive {
    fn acquire() -> Result<Self, String> {
        use windows_sys::Win32::{
            Foundation::*,
            Security::{Authorization::*, SECURITY_ATTRIBUTES},
            System::Threading::*,
        };
        unsafe {
            let mut descriptor = ptr::null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide("D:P(A;;GA;;;SY)(A;;GA;;;BA)").as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                ptr::null_mut(),
            ) == 0
            {
                return Err(std::io::Error::last_os_error().to_string());
            }
            let attributes = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor,
                bInheritHandle: 0,
            };
            let handle = CreateMutexW(
                &attributes,
                0,
                wide(r"Global\DefendTClod-ServiceRecovery").as_ptr(),
            );
            LocalFree(descriptor);
            if handle.is_null() {
                return Err(std::io::Error::last_os_error().to_string());
            }
            let wait = WaitForSingleObject(handle, 30_000);
            if wait != WAIT_OBJECT_0 && wait != WAIT_ABANDONED {
                CloseHandle(handle);
                return Err("Protection service is still active".into());
            }
            Ok(Self(handle))
        }
    }
}
impl Drop for Exclusive {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::System::Threading::ReleaseMutex(self.0);
            windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

pub fn recover() -> Result<(), String> {
    let _exclusive = Exclusive::acquire()?;
    recover_locked()
}

fn install_path() -> Result<std::path::PathBuf, String> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::{
        System::Com::CoTaskMemFree,
        UI::Shell::{FOLDERID_ProgramFiles, SHGetKnownFolderPath},
    };
    unsafe {
        let mut path = ptr::null_mut();
        let result = SHGetKnownFolderPath(&FOLDERID_ProgramFiles, 0, ptr::null_mut(), &mut path);
        if result < 0 {
            return Err(format!("Program Files location unavailable: {result}"));
        }
        let mut length = 0;
        while *path.add(length) != 0 {
            length += 1;
        }
        let path_buf = std::path::PathBuf::from(std::ffi::OsString::from_wide(
            std::slice::from_raw_parts(path, length),
        ));
        CoTaskMemFree(path.cast());
        Ok(path_buf.join("DefendTClod").join("DefendTClod.Service.exe"))
    }
}

fn ensure_installed() -> Result<(), String> {
    ensure_installed_from(&std::env::current_exe().map_err(|e| e.to_string())?)
}

fn ensure_installed_from(source: &std::path::Path) -> Result<(), String> {
    unsafe {
        let manager = OpenSCManagerW(
            ptr::null(),
            ptr::null(),
            SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE,
        );
        if manager.is_null() {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let existing = OpenServiceW(manager, wide(NAME).as_ptr(), SERVICE_QUERY_STATUS);
        if !existing.is_null() {
            CloseServiceHandle(existing);
            CloseServiceHandle(manager);
            return Ok(());
        }
        let result = (|| {
            let target = install_path()?;
            let directory = target.parent().unwrap();
            std::fs::create_dir(directory)
                .map_err(|e| format!("Cannot create a new protected service directory: {e}"))?;
            // Refuse existing reparse points in the privileged installation directory.
            use std::os::windows::fs::MetadataExt;
            for path in [directory, target.as_path()] {
                if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_attributes() & 0x400 != 0) {
                    return Err("Invalid service installation path".into());
                }
            }
            std::fs::copy(source, &target).map_err(|e| e.to_string())?;
            let binary = wide(&format!("\"{}\" --service", target.display()));
            let service = CreateServiceW(
                manager,
                wide(NAME).as_ptr(),
                wide("DefendTClod Protection Service").as_ptr(),
                SERVICE_CHANGE_CONFIG | SERVICE_START | 0x10000,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                binary.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
            );
            if service.is_null() {
                return Err(std::io::Error::last_os_error().to_string());
            }
            let mut command = wide(&format!("\"{}\" --service-recover", target.display()));
            let mut action = SC_ACTION {
                Type: SC_ACTION_RUN_COMMAND,
                Delay: 0,
            };
            let actions = SERVICE_FAILURE_ACTIONSW {
                dwResetPeriod: 86400,
                lpRebootMsg: ptr::null_mut(),
                lpCommand: command.as_mut_ptr(),
                cActions: 1,
                lpsaActions: &mut action,
            };
            let flags = SERVICE_FAILURE_ACTIONS_FLAG {
                fFailureActionsOnNonCrashFailures: 1,
            };
            let configured = ChangeServiceConfig2W(
                service,
                SERVICE_CONFIG_FAILURE_ACTIONS,
                (&actions as *const SERVICE_FAILURE_ACTIONSW).cast(),
            ) != 0
                && ChangeServiceConfig2W(
                    service,
                    SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
                    (&flags as *const SERVICE_FAILURE_ACTIONS_FLAG).cast(),
                ) != 0;
            let failure = std::io::Error::last_os_error();
            if !configured {
                DeleteService(service);
            }
            CloseServiceHandle(service);
            if configured {
                Ok(())
            } else {
                Err(failure.to_string())
            }
        })();
        CloseServiceHandle(manager);
        result
    }
}

pub fn reset() -> Result<(), String> {
    unsafe {
        let manager = OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT);
        if manager.is_null() {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let service = OpenServiceW(
            manager,
            wide(NAME).as_ptr(),
            SERVICE_STOP | SERVICE_QUERY_STATUS,
        );
        CloseServiceHandle(manager);
        if service.is_null() {
            if std::io::Error::last_os_error().raw_os_error() == Some(1060) {
                let (config, _) = crate::core::config::Config::load(&platform::profiles_path());
                if config.enabled {
                    let mut terminator = platform::ProcessTerminator::new();
                    let deadline = Instant::now() + Duration::from_secs(10);
                    loop {
                        match terminator
                            .terminate_and_confirm(&config.profiles[config.selected].apps)
                        {
                            Ok(()) => break,
                            Err(error) if Instant::now() >= deadline => return Err(error),
                            Err(_) => thread::sleep(Duration::from_millis(75)),
                        }
                    }
                }
                return platform::reset_own_rules();
            }
            return Err(std::io::Error::last_os_error().to_string());
        }
        let mut status: SERVICE_STATUS = std::mem::zeroed();
        ControlService(service, SERVICE_CONTROL_STOP, &mut status);
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if QueryServiceStatus(service, &mut status) == 0 {
                CloseServiceHandle(service);
                return Err(std::io::Error::last_os_error().to_string());
            }
            if status.dwCurrentState == SERVICE_STOPPED {
                break;
            }
            if Instant::now() >= deadline {
                CloseServiceHandle(service);
                return Err("Service did not stop; protection remains active".into());
            }
            thread::sleep(Duration::from_millis(100));
        }
        CloseServiceHandle(service);
    }
    let _exclusive = Exclusive::acquire()?;
    recover_locked()?;
    platform::reset_own_rules()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires administrator rights and no installed DefendTClod service"]
    fn elevated_service_crash_recovery() {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, TerminateProcess, PROCESS_TERMINATE,
        };
        let source = std::path::PathBuf::from(
            std::env::var_os("DEFENDTCLOD_TEST_SERVICE_EXE").expect("test application path"),
        );
        let target = install_path().unwrap();
        assert!(
            !target.parent().unwrap().exists(),
            "test requires unused installation directory"
        );
        let manager = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) };
        assert!(!manager.is_null());
        let existing = unsafe { OpenServiceW(manager, wide(NAME).as_ptr(), SERVICE_QUERY_STATUS) };
        assert!(existing.is_null(), "test requires no existing service");
        unsafe {
            CloseServiceHandle(manager);
        }
        ensure_installed_from(&source).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = reset();
                unsafe {
                    let manager = OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT);
                    let service = OpenServiceW(manager, wide(NAME).as_ptr(), 0x10000);
                    if !service.is_null() {
                        DeleteService(service);
                        CloseServiceHandle(service);
                    }
                    if !manager.is_null() {
                        CloseServiceHandle(manager);
                    }
                }
                let _ = std::fs::remove_file(&self.0);
                let _ = std::fs::remove_dir(self.0.parent().unwrap());
            }
        }
        let _cleanup = Cleanup(target);
        let fixture = std::env::temp_dir().join(format!(
            "defendtclod-svc-fixture-{}.exe",
            std::process::id()
        ));
        std::fs::copy(
            std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap())
                .join("System32")
                .join("curl.exe"),
            &fixture,
        )
        .unwrap();
        struct FileCleanup(std::path::PathBuf);
        impl Drop for FileCleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let _fixture = FileCleanup(fixture.clone());
        let profile = Profile {
            name: "Service fixture".into(),
            ip: "203.0.113.42".into(),
            apps: vec![fixture],
            adapter: "nonexistent-test-adapter".into(),
        };
        use std::os::windows::process::CommandExt;
        let mut controller = std::process::Command::new(
            std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap())
                .join("System32")
                .join("ping.exe"),
        )
        .args(["-n", "60", "127.0.0.1"])
        .creation_flags(0x08000000)
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
        start_service().unwrap();
        let id = next_request_id().unwrap();
        write(
            "Request",
            &Request {
                id,
                action: Action::Start {
                    profile: profile.clone(),
                    owner_pid: controller.id(),
                },
            },
        )
        .unwrap();
        let owner_guard = ServiceGuard {
            id,
            created: Instant::now(),
        };
        let deadline = Instant::now() + Duration::from_secs(20);
        while owner_guard.status() != Status::Blocked {
            assert!(
                Instant::now() < deadline,
                "service did not protect GUI fixture"
            );
            thread::sleep(Duration::from_millis(50));
        }
        let start = Instant::now();
        controller.kill().unwrap();
        controller.wait().unwrap();
        while !owner_guard.recovered() {
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "GUI crash recovery failed"
            );
            thread::sleep(Duration::from_millis(50));
        }
        println!("GUI crash recovery in {:?}", start.elapsed());
        thread::sleep(Duration::from_secs(1));
        let guard = ServiceGuard::start(profile.clone()).unwrap();
        let started = Instant::now();
        while guard.status() != Status::Blocked {
            assert!(
                started.elapsed() < Duration::from_secs(20),
                "service failed to arm: {:?}",
                guard.status()
            );
            thread::sleep(Duration::from_millis(50));
        }
        guard.stop_and_close_apps().unwrap();
        let deadline = Instant::now() + Duration::from_secs(15);
        while guard.status() != Status::Stopped {
            assert!(
                Instant::now() < deadline,
                "Normal service exit did not complete"
            );
            thread::sleep(Duration::from_millis(50));
        }
        ServiceGuard::exit_idle();
        let guard = ServiceGuard::start(profile).unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        while guard.status() != Status::Blocked {
            assert!(
                Instant::now() < deadline,
                "Restart after normal Exit did not arm"
            );
            thread::sleep(Duration::from_millis(50));
        }
        println!("Service armed in {:?}", started.elapsed());
        unsafe {
            let manager = OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT);
            let service = OpenServiceW(manager, wide(NAME).as_ptr(), SERVICE_QUERY_STATUS);
            let mut status: SERVICE_STATUS_PROCESS = std::mem::zeroed();
            let mut size = 0;
            assert_ne!(
                QueryServiceStatusEx(
                    service,
                    SC_STATUS_PROCESS_INFO,
                    (&mut status as *mut SERVICE_STATUS_PROCESS).cast(),
                    std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
                    &mut size
                ),
                0
            );
            assert_ne!(status.dwProcessId, 0);
            let process = OpenProcess(PROCESS_TERMINATE, 0, status.dwProcessId);
            assert!(!process.is_null());
            assert_ne!(TerminateProcess(process, 123), 0);
            CloseHandle(process);
            CloseServiceHandle(service);
            CloseServiceHandle(manager);
        }
        let started = Instant::now();
        while !guard.recovered() {
            assert!(
                started.elapsed() < Duration::from_secs(30),
                "SCM did not complete recovery"
            );
            thread::sleep(Duration::from_millis(50));
        }
        assert!(read::<Option<Profile>>("Active")
            .unwrap()
            .flatten()
            .is_none());
        println!(
            "SCM recovered after forced service crash in {:?}",
            started.elapsed()
        );
    }
    #[test]
    #[ignore = "manual Surfshark disconnect/reconnect; requires administrator rights"]
    fn elevated_surfshark_disconnect() {
        use std::os::windows::process::CommandExt;
        use std::{
            io::Write,
            process::{Command, Stdio},
            sync::{
                atomic::{AtomicBool, AtomicUsize},
                Arc,
            },
        };
        let source =
            std::path::PathBuf::from(std::env::var_os("DEFENDTCLOD_TEST_SERVICE_EXE").unwrap());
        let target = install_path().unwrap();
        assert!(
            !target.parent().unwrap().exists(),
            "test requires unused installation directory"
        );
        ensure_installed_from(&source).unwrap();
        struct Cleanup {
            target: std::path::PathBuf,
            fixtures: Vec<std::path::PathBuf>,
        }
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = reset();
                unsafe {
                    let manager = OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT);
                    let service = OpenServiceW(manager, wide(NAME).as_ptr(), 0x10000);
                    if !service.is_null() {
                        DeleteService(service);
                        CloseServiceHandle(service);
                    }
                    if !manager.is_null() {
                        CloseServiceHandle(manager);
                    }
                }
                for fixture in &self.fixtures {
                    let _ = std::fs::remove_file(fixture);
                }
                let _ = std::fs::remove_file(&self.target);
                let _ = std::fs::remove_dir(self.target.parent().unwrap());
            }
        }
        let mut cleanup = Cleanup {
            target,
            fixtures: vec![],
        };
        let network = platform::NetworkEvents::start();
        let adapters = platform::adapters().unwrap();
        let adapter = adapters
            .into_iter()
            .find(|adapter| {
                let description =
                    format!("{} {}", adapter.name, adapter.description).to_lowercase();
                adapter.up
                    && adapter.source(true).is_some()
                    && (description.contains("surfshark")
                        || description.contains("wireguard")
                        || description.contains("wintun"))
            })
            .expect("No active Surfshark/WireGuard adapter found. Connect Surfshark first.");
        println!("Testing adapter: {}", adapter.name);
        let expected = crate::core::ip_monitor::capture_adapter_ip(
            adapter.id.clone(),
            Some("192.0.2.1".parse().unwrap()),
        )
        .recv_timeout(Duration::from_secs(8))
        .unwrap()
        .expect("Could not capture trusted VPN public IP");
        let system =
            std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32");
        let curl =
            std::env::temp_dir().join(format!("defendtclod-vpn-curl-{}.exe", std::process::id()));
        let parent =
            std::env::temp_dir().join(format!("defendtclod-vpn-parent-{}.exe", std::process::id()));
        std::fs::copy(system.join("curl.exe"), &curl).unwrap();
        cleanup.fixtures.push(curl.clone());
        std::fs::copy(system.join("cmd.exe"), &parent).unwrap();
        cleanup.fixtures.push(parent.clone());
        let guard = ServiceGuard::start(Profile {
            name: "VPN fixture".into(),
            ip: expected.to_string(),
            adapter: adapter.id.clone(),
            apps: vec![curl.clone(), parent.clone()],
        })
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        while guard.status() != Status::Allowed {
            assert!(
                Instant::now() < deadline,
                "Service did not authorize trusted VPN: {:?}",
                guard.status()
            );
            thread::sleep(Duration::from_millis(50));
        }
        let good = Arc::new(AtomicUsize::new(0));
        let leaked = Arc::new(AtomicUsize::new(0));
        let failed = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let worker = {
            let (good, leaked, failed, stop) =
                (good.clone(), leaked.clone(), failed.clone(), stop.clone());
            thread::spawn(move || {
                let mut ipv6 = false;
                while !stop.load(Ordering::Acquire) {
                    let url = if ipv6 {
                        "https://api6.ipify.org"
                    } else {
                        "https://api.ipify.org"
                    };
                    let family = if ipv6 { "--ipv6" } else { "--ipv4" };
                    let output = Command::new(&curl)
                        .creation_flags(0x08000000)
                        .args([family, "--noproxy", "*", "--silent", "--max-time", "2", url])
                        .output();
                    match output.ok().filter(|o| o.status.success()).and_then(|o| {
                        String::from_utf8_lossy(&o.stdout)
                            .trim()
                            .parse::<IpAddr>()
                            .ok()
                    }) {
                        Some(ip) if ip == expected => {
                            good.fetch_add(1, Ordering::Relaxed);
                        }
                        Some(_) => {
                            leaked.fetch_add(1, Ordering::Relaxed);
                        }
                        None => {
                            failed.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    ipv6 = !ipv6;
                    thread::sleep(Duration::from_millis(300));
                }
            })
        };
        struct StopWorker(Arc<AtomicBool>, Option<thread::JoinHandle<()>>);
        impl Drop for StopWorker {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
                if let Some(worker) = self.1.take() {
                    let _ = worker.join();
                }
            }
        }
        let _worker = StopWorker(stop, Some(worker));
        let deadline = Instant::now() + Duration::from_secs(15);
        while good.load(Ordering::Relaxed) == 0 {
            assert!(
                Instant::now() < deadline,
                "No successful fixture request through VPN"
            );
            thread::sleep(Duration::from_millis(50));
        }
        let mut child = Command::new(&parent)
            .creation_flags(0x08000000)
            .args(["/d", "/c", "ping -n 120 127.0.0.1 > NUL"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        thread::sleep(Duration::from_millis(400));
        assert!(
            child.try_wait().unwrap().is_none(),
            "Fixture exited before disconnect"
        );
        let baseline = network.signal.versions().0;
        println!("READY: disconnect Surfshark now. Do not reconnect until RECONNECT appears.");
        std::io::stdout().flush().unwrap();
        let deadline = Instant::now() + Duration::from_secs(90);
        let mut event = None;
        let mut blocked = None;
        let mut closed = None;
        while Instant::now() < deadline {
            if network.signal.versions().0 != baseline && event.is_none() {
                event = Some(Instant::now());
            }
            if guard.status() == Status::Blocked && blocked.is_none() {
                blocked = Some(Instant::now());
            }
            if child.try_wait().unwrap().is_some() && closed.is_none() {
                closed = Some(Instant::now());
            }
            if event.is_some() && blocked.is_some() && closed.is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let event = event.expect("No network change detected within 90 seconds");
        let blocked = blocked.expect("Service did not report blocked");
        let closed = closed.expect("Fixture did not exit");
        println!(
            "Network event -> blocked report: {:?}; fixture exit: {:?}",
            blocked.saturating_duration_since(event),
            closed.saturating_duration_since(event)
        );
        thread::sleep(Duration::from_secs(8));
        println!("RECONNECT: reconnect Surfshark now. Successful trusted responses: {}; nontrusted responses: {}; failed or blocked attempts: {}", good.load(Ordering::Relaxed), leaked.load(Ordering::Relaxed), failed.load(Ordering::Relaxed));
        std::io::stdout().flush().unwrap();
        let deadline = Instant::now() + Duration::from_secs(45);
        while Instant::now() < deadline && guard.status() != Status::Allowed {
            thread::sleep(Duration::from_millis(100));
        }
        println!("After reconnect: {:?}", guard.status());
        assert_eq!(
            leaked.load(Ordering::Relaxed),
            0,
            "An unapproved public IP was returned to protected fixture"
        );
        guard.stop_and_close_apps().unwrap();
        let deadline = Instant::now() + Duration::from_secs(15);
        while guard.status() != Status::Stopped {
            assert!(
                Instant::now() < deadline,
                "Service did not remove fixture filters"
            );
            thread::sleep(Duration::from_millis(100));
        }
    }
}

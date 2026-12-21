use std::ptr;
use windows_sys::Win32::{
    Foundation::{CloseHandle, GetLastError, LocalFree, ERROR_ALREADY_EXISTS, HANDLE},
    Security::{
        Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
        SECURITY_ATTRIBUTES,
    },
    System::Threading::CreateMutexW,
    UI::WindowsAndMessaging::MessageBoxW,
};

pub struct Instance(HANDLE);

impl Drop for Instance {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

fn try_acquire(name: &str) -> Result<Option<Instance>, String> {
    let name = wide(name);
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
        let handle = CreateMutexW(&attributes, 0, name.as_ptr());
        let error = GetLastError();
        LocalFree(descriptor);
        if handle.is_null() {
            return Err(std::io::Error::from_raw_os_error(error as i32).to_string());
        }
        if error == ERROR_ALREADY_EXISTS {
            CloseHandle(handle);
            return Ok(None);
        }
        Ok(Some(Instance(handle)))
    }
}

pub fn acquire() -> Option<(Instance, Instance)> {
    // Keep the old session-local lock for compatibility with 0.4.x and also
    // exclude controllers in other Windows logon sessions.
    let result = (|| {
        let Some(global) = try_acquire(r"Global\DefendTClod-Controller")? else {
            return Ok(None);
        };
        let Some(local) = try_acquire(r"Local\DefendTClod-Instance")? else {
            return Ok(None);
        };
        Ok::<_, String>(Some((global, local)))
    })();
    match result {
        Ok(Some(instance)) => Some(instance),
        Ok(None) => {
            show_message("DefendTClod is already running.");
            None
        }
        Err(error) => {
            show_message(&format!(
                "Could not acquire the protection controller lock: {error}"
            ));
            None
        }
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

pub fn show_message(message: &str) {
    let title = wide("DefendTClod");
    let text = wide(message);
    unsafe {
        MessageBoxW(ptr::null_mut(), text.as_ptr(), title.as_ptr(), 0x40);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires an elevated Windows token"]
    fn elevated_controller_lock_is_exclusive_and_reusable() {
        let name = format!(r"Global\DefendTClod-Controller-Test-{}", std::process::id());
        let first = try_acquire(&name).unwrap().unwrap();
        assert!(try_acquire(&name).unwrap().is_none());
        drop(first);
        assert!(try_acquire(&name).unwrap().is_some());
    }
}

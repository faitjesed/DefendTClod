use std::{ffi::c_void, ptr};

type Handle = *mut c_void;

#[link(name = "kernel32")]
extern "system" {
    fn CreateMutexW(attributes: *const c_void, initial_owner: i32, name: *const u16) -> Handle;
    fn GetLastError() -> u32;
    fn CloseHandle(handle: Handle) -> i32;
}

#[link(name = "user32")]
extern "system" {
    fn MessageBoxW(window: Handle, text: *const u16, caption: *const u16, flags: u32) -> i32;
}

pub struct Instance(Handle);

impl Drop for Instance {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

pub fn acquire() -> Option<Instance> {
    let name = wide("Local\\DefendTClod-Instance");
    let handle = unsafe { CreateMutexW(ptr::null(), 0, name.as_ptr()) };
    let error = unsafe { GetLastError() };
    if !handle.is_null() && error != 183 {
        return Some(Instance(handle));
    }
    if !handle.is_null() {
        unsafe {
            CloseHandle(handle);
        }
    }
    let title = wide("DefendTClod");
    let text = wide(if error == 183 {
        "DefendTClod is already running."
    } else {
        "Could not initialize the application."
    });
    unsafe {
        MessageBoxW(ptr::null_mut(), text.as_ptr(), title.as_ptr(), 0x40);
    }
    None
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

//! Compile-time platform boundary. Each supported operating system supplies the same backend API.
#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "windows")]
pub(crate) use windows::*;

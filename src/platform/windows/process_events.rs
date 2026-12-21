use crate::core::network::Signal;
use std::{
    ffi::c_void,
    mem, ptr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread::{self, JoinHandle},
};
use windows_sys::{
    core::GUID,
    Win32::{Foundation::ERROR_ALREADY_EXISTS, System::Diagnostics::Etw::*},
};

const PROVIDER: GUID = GUID::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716);
#[cfg(not(feature = "integration-test"))]
const SESSION: &str = "DefendTClod-ProcessEvents";
#[cfg(feature = "integration-test")]
const SESSION: &str = "DefendTClod-Test-ProcessEvents";

#[repr(C)]
struct Properties {
    trace: EVENT_TRACE_PROPERTIES,
    name: [u16; 128],
}

impl Properties {
    fn new() -> Self {
        let mut properties: Self = unsafe { mem::zeroed() };
        properties.trace.Wnode.BufferSize = mem::size_of::<Self>() as u32;
        properties.trace.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        properties.trace.Wnode.ClientContext = 1;
        properties.trace.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        properties.trace.FlushTimer = 1;
        properties.trace.LoggerNameOffset = mem::offset_of!(Self, name) as u32;
        for (index, unit) in SESSION.encode_utf16().enumerate() {
            properties.name[index] = unit;
        }
        properties
    }
}

pub struct ProcessEvents {
    controller: CONTROLTRACE_HANDLE,
    consumer: PROCESSTRACE_HANDLE,
    worker: Option<JoinHandle<()>>,
    running: Arc<AtomicBool>,
}

impl ProcessEvents {
    pub fn start(signal: Arc<Signal>) -> Result<Self, String> {
        let mut properties = Properties::new();
        let mut controller = CONTROLTRACE_HANDLE { Value: 0 };
        let mut code = unsafe {
            StartTraceW(
                &mut controller,
                properties.name.as_ptr(),
                &mut properties.trace,
            )
        };
        if code == ERROR_ALREADY_EXISTS {
            // Only our uniquely named abandoned session is removed.
            unsafe {
                ControlTraceW(
                    CONTROLTRACE_HANDLE { Value: 0 },
                    properties.name.as_ptr(),
                    &mut properties.trace,
                    EVENT_TRACE_CONTROL_STOP,
                );
            }
            properties = Properties::new();
            code = unsafe {
                StartTraceW(
                    &mut controller,
                    properties.name.as_ptr(),
                    &mut properties.trace,
                )
            };
        }
        if code != 0 {
            return Err(format!("Process ETW session: {code}"));
        }
        let start = (|| {
            let code = unsafe {
                EnableTraceEx2(
                    controller,
                    &PROVIDER,
                    EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                    TRACE_LEVEL_INFORMATION as u8,
                    0x10,
                    0,
                    1000,
                    ptr::null(),
                )
            };
            if code != 0 {
                return Err(format!("Enable process events: {code}"));
            }
            let mut logfile: EVENT_TRACE_LOGFILEW = unsafe { mem::zeroed() };
            logfile.LoggerName = properties.name.as_mut_ptr();
            logfile.Anonymous1.ProcessTraceMode =
                PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
            logfile.Anonymous2.EventRecordCallback = Some(on_event);
            logfile.Context = Arc::as_ptr(&signal) as *mut c_void;
            let consumer = unsafe { OpenTraceW(&mut logfile) };
            if consumer.Value == u64::MAX {
                return Err(format!("Open process trace: {}", unsafe {
                    windows_sys::Win32::Foundation::GetLastError()
                }));
            }
            let running = Arc::new(AtomicBool::new(true));
            let thread_running = running.clone();
            let worker = thread::spawn(move || {
                unsafe {
                    ProcessTrace(&consumer, 1, ptr::null(), ptr::null());
                }
                thread_running.store(false, Ordering::Release);
                // Keep the callback context alive throughout ProcessTrace.
                drop(signal);
            });
            Ok(Self {
                controller,
                consumer,
                worker: Some(worker),
                running,
            })
        })();
        if start.is_err() {
            unsafe {
                ControlTraceW(
                    controller,
                    ptr::null(),
                    &mut properties.trace,
                    EVENT_TRACE_CONTROL_STOP,
                );
            }
        }
        start
    }

    pub fn running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }
}

impl Drop for ProcessEvents {
    fn drop(&mut self) {
        let mut properties = Properties::new();
        unsafe {
            ControlTraceW(
                self.controller,
                ptr::null(),
                &mut properties.trace,
                EVENT_TRACE_CONTROL_STOP,
            );
            CloseTrace(self.consumer);
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

unsafe extern "system" fn on_event(record: *mut EVENT_RECORD) {
    let Some(record) = record.as_ref() else {
        return;
    };
    if record.EventHeader.EventDescriptor.Id == 1 {
        if let Some(signal) = record.UserContext.cast::<Signal>().as_ref() {
            signal.process_started();
        }
    }
}

use sha2::{Digest, Sha256};
use std::{
    ffi::c_void,
    mem,
    os::windows::ffi::OsStrExt,
    path::{Path, PathBuf},
    ptr,
};
use windows_sys::{
    core::GUID,
    Win32::{
        Foundation::{FWP_E_ALREADY_EXISTS, FWP_E_FILTER_NOT_FOUND, HANDLE},
        NetworkManagement::WindowsFilteringPlatform::*,
        System::Rpc::RPC_C_AUTHN_WINNT,
    },
};

const SUBLAYER: GUID = GUID::from_u128(0xa61bf917_cc09_4e03_9fb8_e9f2d16477c1);
const LAYERS: [GUID; 4] = [
    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
];

fn result(code: u32, operation: &str) -> Result<(), String> {
    if code == 0 {
        Ok(())
    } else {
        Err(format!("{operation} failed (WFP 0x{code:08X})"))
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

struct Engine(HANDLE);
impl Engine {
    fn open(dynamic: bool) -> Result<Self, String> {
        unsafe {
            let mut session: FWPM_SESSION0 = mem::zeroed();
            let mut display = wide("DefendTClod");
            session.displayData.name = display.as_mut_ptr();
            session.txnWaitTimeoutInMSec = 1000;
            if dynamic {
                session.flags = FWPM_SESSION_FLAG_DYNAMIC;
            }
            let mut handle = ptr::null_mut();
            result(
                FwpmEngineOpen0(
                    ptr::null(),
                    RPC_C_AUTHN_WINNT,
                    ptr::null(),
                    &session,
                    &mut handle,
                ),
                "Open filter engine",
            )?;
            Ok(Self(handle))
        }
    }

    fn transaction(&self, operation: impl FnOnce() -> Result<(), String>) -> Result<(), String> {
        result(
            unsafe { FwpmTransactionBegin0(self.0, 0) },
            "Begin filter transaction",
        )?;
        match operation() {
            Ok(()) => {
                let commit = result(
                    unsafe { FwpmTransactionCommit0(self.0) },
                    "Commit filter transaction",
                );
                if commit.is_err() {
                    unsafe {
                        FwpmTransactionAbort0(self.0);
                    }
                }
                commit
            }
            Err(error) => {
                unsafe {
                    FwpmTransactionAbort0(self.0);
                }
                Err(error)
            }
        }
    }

    fn sublayer(&self) -> Result<(), String> {
        unsafe {
            let mut layer: FWPM_SUBLAYER0 = mem::zeroed();
            let mut title = wide("DefendTClod application protection");
            layer.subLayerKey = SUBLAYER;
            layer.displayData.name = title.as_mut_ptr();
            layer.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
            layer.weight = u16::MAX;
            let code = FwpmSubLayerAdd0(self.0, &layer, ptr::null_mut());
            if code == FWP_E_ALREADY_EXISTS as u32 {
                Ok(())
            } else {
                result(code, "Create protection sublayer")
            }
        }
    }

    fn delete(&self, key: &GUID) -> Result<(), String> {
        let code = unsafe { FwpmFilterDeleteByKey0(self.0, key) };
        if code == FWP_E_FILTER_NOT_FOUND as u32 {
            Ok(())
        } else {
            result(code, "Remove application filter")
        }
    }

    fn close(&mut self) -> Result<(), String> {
        if self.0.is_null() {
            return Ok(());
        }
        result(
            unsafe { FwpmEngineClose0(self.0) },
            "Close temporary filter session",
        )?;
        self.0 = ptr::null_mut();
        Ok(())
    }

    fn add(
        &self,
        path: &Path,
        layer: usize,
        allow: Option<(u64, GUID)>,
        persistent: bool,
    ) -> Result<(), String> {
        let mut filename: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        unsafe {
            let mut app_id: *mut FWP_BYTE_BLOB = ptr::null_mut();
            result(
                FwpmGetAppIdFromFileName0(filename.as_mut_ptr(), &mut app_id),
                &format!("Resolve executable {}", path.display()),
            )?;
            let mut luid = allow.map(|(luid, _)| luid).unwrap_or_default();
            let mut conditions = vec![FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_BYTE_BLOB_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app_id },
                },
            }];
            if let Some((_, route_field)) = allow {
                for field in [FWPM_CONDITION_IP_LOCAL_INTERFACE, route_field] {
                    conditions.push(FWPM_FILTER_CONDITION0 {
                        fieldKey: field,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_UINT64,
                            Anonymous: FWP_CONDITION_VALUE0_0 { uint64: &mut luid },
                        },
                    });
                }
                let alternate_direction = if layer < 2 {
                    route_field.data1 == FWPM_CONDITION_IP_ARRIVAL_INTERFACE.data1
                } else {
                    route_field.data1 == FWPM_CONDITION_IP_NEXTHOP_INTERFACE.data1
                };
                if alternate_direction {
                    conditions.push(FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_FLAGS,
                        matchType: FWP_MATCH_FLAGS_ALL_SET,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_UINT32,
                            Anonymous: FWP_CONDITION_VALUE0_0 {
                                uint32: FWP_CONDITION_FLAG_IS_REAUTHORIZE,
                            },
                        },
                    });
                }
            }
            let mut filter: FWPM_FILTER0 = mem::zeroed();
            let mut display = wide(if allow.is_some() {
                "DefendTClod verified VPN access"
            } else {
                "DefendTClod fail-closed block"
            });
            filter.displayData.name = display.as_mut_ptr();
            filter.filterKey = if persistent {
                block_key(path, layer)
            } else {
                GUID::from_u128(0)
            };
            filter.layerKey = LAYERS[layer];
            filter.subLayerKey = SUBLAYER;
            filter.flags = if persistent {
                FWPM_FILTER_FLAG_PERSISTENT
            } else {
                0
            };
            if allow.is_none() {
                filter.flags |= FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT;
            }
            filter.weight = FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 {
                    uint8: if allow.is_some() { 15 } else { 1 },
                },
            };
            filter.numFilterConditions = conditions.len() as u32;
            filter.filterCondition = conditions.as_mut_ptr();
            filter.action.r#type = if allow.is_some() {
                FWP_ACTION_PERMIT
            } else {
                FWP_ACTION_BLOCK
            };
            let mut id = 0;
            let code = FwpmFilterAdd0(self.0, &filter, ptr::null_mut(), &mut id);
            let mut allocation = app_id.cast::<c_void>();
            FwpmFreeMemory0(&mut allocation);
            result(
                code,
                &format!(
                    "Install {} filter for {} (layer {layer})",
                    if allow.is_some() { "permit" } else { "block" },
                    path.display()
                ),
            )
        }
    }

    fn add_permits(&self, path: &Path, luid: u64, ipv4: bool) -> Result<(), String> {
        let layers = if ipv4 { [0, 2] } else { [1, 3] };
        for layer in layers {
            for route_field in [
                FWPM_CONDITION_IP_NEXTHOP_INTERFACE,
                FWPM_CONDITION_IP_ARRIVAL_INTERFACE,
            ] {
                self.add(path, layer, Some((luid, route_field)), false)?;
            }
        }
        Ok(())
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

fn block_key(path: &Path, layer: usize) -> GUID {
    let path = path
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .replace('/', "\\")
        .to_lowercase();
    let mut hash = Sha256::new();
    hash.update(b"DefendTClod persistent ALE filter v1\0");
    hash.update(path.as_bytes());
    hash.update([layer as u8]);
    let bytes: [u8; 16] = hash.finalize()[..16].try_into().unwrap();
    GUID::from_u128(u128::from_be_bytes(bytes))
}

pub struct Policy {
    engine: Engine,
    apps: Vec<PathBuf>,
    permits: Option<Engine>,
}

impl Policy {
    pub fn arm(apps: &[PathBuf]) -> Result<Self, String> {
        let engine = Engine::open(false)?;
        engine.transaction(|| {
            engine.sublayer()?;
            for path in apps {
                for layer in 0..LAYERS.len() {
                    engine.delete(&block_key(path, layer))?;
                    engine.add(path, layer, None, true)?;
                }
            }
            Ok(())
        })?;
        Ok(Self {
            engine,
            apps: apps.to_vec(),
            permits: None,
        })
    }

    pub fn extend(&mut self, paths: &[PathBuf]) -> Result<(), String> {
        self.block()?;
        self.engine.transaction(|| {
            for path in paths {
                for layer in 0..LAYERS.len() {
                    self.engine.delete(&block_key(path, layer))?;
                    self.engine.add(path, layer, None, true)?;
                }
            }
            Ok(())
        })?;
        self.apps.extend_from_slice(paths);
        Ok(())
    }
    pub fn block(&mut self) -> Result<(), String> {
        if let Some(session) = self.permits.as_mut() {
            session.close()?;
        }
        self.permits.take();
        Ok(())
    }

    pub fn allow(&mut self, luid: u64, ipv4: bool) -> Result<(), String> {
        self.block()?;
        let session = Engine::open(true)?;
        session.transaction(|| {
            for path in &self.apps {
                session.add_permits(path, luid, ipv4)?;
            }
            Ok(())
        })?;
        self.permits = Some(session);
        Ok(())
    }

    pub fn disarm(&mut self) -> Result<(), String> {
        self.block()?;
        self.engine.transaction(|| {
            for path in &self.apps {
                for layer in 0..LAYERS.len() {
                    self.engine.delete(&block_key(path, layer))?;
                }
            }
            Ok(())
        })
    }
}

// The IP-checking process must also be unable to accidentally use a different interface.
// All of these filters are dynamic and never persist after the monitor exits.
pub struct ProbeFence {
    _session: Engine,
    pub interface_id: u64,
    pub ipv4: bool,
}

impl ProbeFence {
    pub fn new(luid: u64, ipv4: bool) -> Result<Self, String> {
        let durable = Engine::open(false)?;
        durable.sublayer()?;
        let session = Engine::open(true)?;
        let path = std::env::current_exe().map_err(|error| error.to_string())?;
        session.transaction(|| {
            for layer in 0..LAYERS.len() {
                session.add(&path, layer, None, false)?;
            }
            session.add_permits(&path, luid, ipv4)
        })?;
        Ok(Self {
            _session: session,
            interface_id: luid,
            ipv4,
        })
    }
}

pub fn remove_blocks(apps: &[PathBuf]) -> Result<(), String> {
    let engine = Engine::open(false)?;
    engine.transaction(|| {
        for path in apps {
            for layer in 0..LAYERS.len() {
                engine.delete(&block_key(path, layer))?;
            }
        }
        Ok(())
    })
}

pub fn reset_own_filters() -> Result<(), String> {
    let engine = Engine::open(false)?;
    let keys = unsafe {
        let mut enumeration = ptr::null_mut();
        result(
            FwpmFilterCreateEnumHandle0(engine.0, ptr::null(), &mut enumeration),
            "Enumerate filters",
        )?;
        let collected = (|| {
            let mut keys = Vec::new();
            loop {
                let mut entries: *mut *mut FWPM_FILTER0 = ptr::null_mut();
                let mut count = 0;
                result(
                    FwpmFilterEnum0(engine.0, enumeration, 128, &mut entries, &mut count),
                    "Read filters",
                )?;
                if count != 0 {
                    for entry in std::slice::from_raw_parts(entries, count as usize) {
                        if let Some(filter) = entry.as_ref() {
                            let key = filter.subLayerKey;
                            if key.data1 == SUBLAYER.data1
                                && key.data2 == SUBLAYER.data2
                                && key.data3 == SUBLAYER.data3
                                && key.data4 == SUBLAYER.data4
                            {
                                keys.push(filter.filterKey);
                            }
                        }
                    }
                }
                let mut allocation = entries.cast::<c_void>();
                if !allocation.is_null() {
                    FwpmFreeMemory0(&mut allocation);
                }
                if count < 128 {
                    break;
                }
            }
            Ok::<_, String>(keys)
        })();
        FwpmFilterDestroyEnumHandle0(engine.0, enumeration);
        collected?
    };
    engine.transaction(|| {
        for key in &keys {
            engine.delete(key)?;
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persistent_filter_keys_are_stable_and_layer_specific() {
        let first = block_key(Path::new(r"C:\Apps\Test.exe"), 0);
        let matching = block_key(Path::new(r"c:\apps\test.EXE"), 0);
        let other = block_key(Path::new(r"C:\Apps\Test.exe"), 1);
        assert_eq!(first.data1, matching.data1);
        assert_eq!(first.data4, matching.data4);
        assert_ne!(first.data4, other.data4);
    }

    // Explicitly elevated integration test with a disposable copy of Windows curl and a local TCP server.
    #[test]
    #[ignore]
    fn elevated_policy_roundtrip() {
        use std::os::windows::process::CommandExt;
        use std::{
            io::{Read, Write},
            net::TcpListener,
            process::Command,
            sync::{
                atomic::{AtomicBool, Ordering},
                Arc,
            },
            time::Duration,
        };
        let current = std::env::current_exe().unwrap();
        let fixture = current.with_file_name(format!(
            "defendtclod-wfp-fixture-{}.exe",
            std::process::id()
        ));
        let system_root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        std::fs::copy(
            PathBuf::from(system_root).join(r"System32\curl.exe"),
            &fixture,
        )
        .unwrap();
        let helper =
            fixture.with_file_name(format!("defendtclod-wfp-helper-{}.exe", std::process::id()));
        std::fs::copy(&fixture, &helper).unwrap();
        struct Cleanup {
            fixture: PathBuf,
            helper: PathBuf,
            policy: Option<Policy>,
        }
        impl Drop for Cleanup {
            fn drop(&mut self) {
                if let Some(policy) = &mut self.policy {
                    let _ = policy.disarm();
                }
                let _ = std::fs::remove_file(&self.fixture);
                let _ = std::fs::remove_file(&self.helper);
            }
        }
        let mut cleanup = Cleanup {
            fixture: fixture.clone(),
            helper: helper.clone(),
            policy: None,
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let stopped = Arc::new(AtomicBool::new(false));
        let stop = stopped.clone();
        let server = std::thread::spawn(move || {
            while !stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
                        let mut request = [0u8; 1024];
                        let _ = stream.read(&mut request);
                        let _ = stream.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK",
                        );
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(10)),
                }
            }
        });
        struct ServerStop {
            flag: Arc<AtomicBool>,
            worker: Option<std::thread::JoinHandle<()>>,
        }
        impl Drop for ServerStop {
            fn drop(&mut self) {
                self.flag.store(true, Ordering::Release);
                if let Some(worker) = self.worker.take() {
                    let _ = worker.join();
                }
            }
        }
        let _server = ServerStop {
            flag: stopped,
            worker: Some(server),
        };
        let can_connect = |path: &Path| {
            Command::new(path)
                .creation_flags(0x08000000)
                .args([
                    "--noproxy",
                    "*",
                    "--silent",
                    "--output",
                    "NUL",
                    "--connect-timeout",
                    "1",
                    "--max-time",
                    "2",
                    &url,
                ])
                .status()
                .unwrap()
                .success()
        };
        assert!(
            can_connect(&fixture),
            "isolated fixture must connect before blocking"
        );
        cleanup.policy = Some(Policy::arm(&[fixture.clone()]).expect("persistent WFP block"));
        assert!(
            !can_connect(&fixture),
            "persistent WFP block must stop the fixture's TCP connection"
        );
        assert!(
            can_connect(&helper),
            "unregistered helper should initially connect"
        );
        let start = std::time::Instant::now();
        cleanup
            .policy
            .as_mut()
            .unwrap()
            .extend(&[helper.clone()])
            .expect("extend WFP policy to helper");
        println!("WFP helper block installed in {:?}", start.elapsed());
        assert!(!can_connect(&helper), "helper policy must reject traffic");
        let adapters = super::super::network::adapters().expect("enumerate network interfaces");
        if let Some(adapter) = adapters
            .iter()
            .find(|adapter| adapter.up && adapter.source(true).is_some())
        {
            cleanup
                .policy
                .as_mut()
                .unwrap()
                .allow(adapter.interface_id, true)
                .expect("dynamic interface permit");
            assert!(
                !can_connect(&fixture),
                "trusted adapter permit must not open the loopback route"
            );
            println!("Verified dynamic interface permit and rejection of nontrusted route.");
        }
        cleanup
            .policy
            .as_mut()
            .unwrap()
            .block()
            .expect("remove dynamic permit");
        cleanup
            .policy
            .as_mut()
            .unwrap()
            .disarm()
            .expect("remove persistent block");
        assert!(
            can_connect(&fixture),
            "fixture must reconnect after removal of WFP rules"
        );
        if let Some(adapter) = adapters
            .iter()
            .find(|adapter| adapter.up && adapter.source(true).is_some())
        {
            let fence = ProbeFence::new(adapter.interface_id, true)
                .expect("restrict the IP probe to the trusted route");
            assert!(
                !can_connect(&fixture),
                "the probe's own receive filter must reject an untrusted connection"
            );
            drop(fence);
            assert!(
                can_connect(&fixture),
                "temporary probe filters must disappear on close"
            );
        }
    }
}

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

#[cfg(not(feature = "integration-test"))]
const SUBLAYER: GUID = GUID::from_u128(0xa61bf917_cc09_4e03_9fb8_e9f2d16477c1);
#[cfg(feature = "integration-test")]
const SUBLAYER: GUID = GUID::from_u128(0x71dd32d1_f567_448b_b4a6_2aca92b4ef63);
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
        self.add_identity(path, None, layer, allow, persistent)
    }

    fn add_identity(
        &self,
        path: &Path,
        family: Option<&str>,
        layer: usize,
        allow: Option<(u64, GUID)>,
        persistent: bool,
    ) -> Result<(), String> {
        use windows_sys::Win32::Security::{
            FreeSid, Isolation::DeriveAppContainerSidFromAppContainerName,
        };
        unsafe {
            let mut app_id: *mut FWP_BYTE_BLOB = ptr::null_mut();
            let mut sid = ptr::null_mut();
            let condition = if let Some(family) = family {
                let code =
                    DeriveAppContainerSidFromAppContainerName(wide(family).as_ptr(), &mut sid);
                if code < 0 || sid.is_null() {
                    return Err(format!("Resolve package SID for {family}: 0x{code:08X}"));
                }
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_ALE_PACKAGE_ID,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_SID,
                        Anonymous: FWP_CONDITION_VALUE0_0 { sid: sid.cast() },
                    },
                }
            } else {
                let mut filename: Vec<u16> =
                    path.as_os_str().encode_wide().chain(Some(0)).collect();
                result(
                    FwpmGetAppIdFromFileName0(filename.as_mut_ptr(), &mut app_id),
                    &format!("Resolve executable {}", path.display()),
                )?;
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_ALE_APP_ID,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_BYTE_BLOB_TYPE,
                        Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app_id },
                    },
                }
            };
            let mut luid = allow.map(|(luid, _)| luid).unwrap_or_default();
            let mut conditions = vec![condition];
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
                family
                    .map(|family| package_block_key(family, layer))
                    .unwrap_or_else(|| block_key(path, layer))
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
            if !app_id.is_null() {
                let mut allocation = app_id.cast::<c_void>();
                FwpmFreeMemory0(&mut allocation);
            }
            if !sid.is_null() {
                FreeSid(sid);
            }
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

    fn add_package_permits(&self, family: &str, luid: u64, ipv4: bool) -> Result<(), String> {
        let layers = if ipv4 { [0, 2] } else { [1, 3] };
        for layer in layers {
            for field in [
                FWPM_CONDITION_IP_NEXTHOP_INTERFACE,
                FWPM_CONDITION_IP_ARRIVAL_INTERFACE,
            ] {
                self.add_identity(
                    Path::new(""),
                    Some(family),
                    layer,
                    Some((luid, field)),
                    false,
                )?;
            }
        }
        Ok(())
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
    #[cfg(not(feature = "integration-test"))]
    hash.update(b"DefendTClod persistent ALE filter v1\0");
    #[cfg(feature = "integration-test")]
    hash.update(b"DefendTClod-Test persistent ALE filter v1\0");
    hash.update(path.as_bytes());
    hash.update([layer as u8]);
    let bytes: [u8; 16] = hash.finalize()[..16].try_into().unwrap();
    GUID::from_u128(u128::from_be_bytes(bytes))
}

fn package_block_key(family: &str, layer: usize) -> GUID {
    // A separate key space preserves the existing executable keys.
    block_key(Path::new(&format!("package:{family}")), layer)
}

fn package_families(apps: &[PathBuf]) -> std::collections::BTreeSet<String> {
    apps.iter()
        .filter_map(|path| super::package_family_name(path))
        .collect()
}
pub struct Policy {
    engine: Engine,
    apps: Vec<PathBuf>,
    families: std::collections::BTreeSet<String>,
    permits: Option<Engine>,
}

impl Policy {
    pub fn arm(apps: &[PathBuf]) -> Result<Self, String> {
        let engine = Engine::open(false)?;
        let families = package_families(apps);
        engine.transaction(|| {
            engine.sublayer()?;
            for family in &families {
                for layer in 0..LAYERS.len() {
                    engine.delete(&package_block_key(family, layer))?;
                    engine.add_identity(Path::new(""), Some(family), layer, None, true)?;
                }
            }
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
            families,
            permits: None,
        })
    }

    pub fn extend(&mut self, paths: &[PathBuf]) -> Result<(), String> {
        self.block()?;
        let families = package_families(paths);
        self.engine.transaction(|| {
            for family in families.difference(&self.families) {
                for layer in 0..LAYERS.len() {
                    self.engine.delete(&package_block_key(family, layer))?;
                    self.engine
                        .add_identity(Path::new(""), Some(family), layer, None, true)?;
                }
            }
            for path in paths {
                for layer in 0..LAYERS.len() {
                    self.engine.delete(&block_key(path, layer))?;
                    self.engine.add(path, layer, None, true)?;
                }
            }
            Ok(())
        })?;
        self.apps.extend_from_slice(paths);
        self.families.extend(families);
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
            for family in &self.families {
                session.add_package_permits(family, luid, ipv4)?;
            }
            for path in &self.apps {
                // An updater can remove an old version after its durable block was installed.
                // Keep that block and avoid trying to resolve the deleted image for a permit.
                if !std::fs::metadata(path)
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
                {
                    session.add_permits(path, luid, ipv4)?;
                }
            }
            Ok(())
        })?;
        self.permits = Some(session);
        Ok(())
    }

    pub fn disarm(&mut self) -> Result<(), String> {
        self.block()?;
        self.engine.transaction(|| {
            for family in &self.families {
                for layer in 0..LAYERS.len() {
                    self.engine.delete(&package_block_key(family, layer))?;
                }
            }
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
        for family in package_families(apps) {
            for layer in 0..LAYERS.len() {
                engine.delete(&package_block_key(&family, layer))?;
            }
        }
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
pub fn has_persistent_blocks(apps: &[PathBuf]) -> Result<bool, String> {
    let engine = Engine::open(false)?;
    for path in apps {
        for layer in 0..LAYERS.len() {
            let mut filter = ptr::null_mut();
            let code =
                unsafe { FwpmFilterGetByKey0(engine.0, &block_key(path, layer), &mut filter) };
            if !filter.is_null() {
                let mut allocation = filter.cast::<c_void>();
                unsafe {
                    FwpmFreeMemory0(&mut allocation);
                }
            }
            if code == 0 {
                return Ok(true);
            }
            if code != FWP_E_FILTER_NOT_FOUND as u32 {
                return Err(format!("Query persistent block failed (0x{code:08X})"));
            }
        }
    }
    Ok(false)
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires administrator rights; synthetic package identity"]
    fn elevated_package_identity_roundtrip() {
        let family = "DefendTClod.IsolatedFixture_abcdefghijklm";
        let engine = Engine::open(false).unwrap();
        struct Cleanup {
            engine: Engine,
            family: &'static str,
        }
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = self.engine.transaction(|| {
                    for layer in 0..LAYERS.len() {
                        self.engine.delete(&package_block_key(self.family, layer))?;
                    }
                    Ok(())
                });
            }
        }
        let cleanup = Cleanup { engine, family };
        cleanup
            .engine
            .transaction(|| {
                cleanup.engine.sublayer()?;
                for layer in 0..LAYERS.len() {
                    cleanup.engine.delete(&package_block_key(family, layer))?;
                    cleanup
                        .engine
                        .add_identity(Path::new(""), Some(family), layer, None, true)?;
                }
                Ok(())
            })
            .unwrap();
        for layer in 0..LAYERS.len() {
            let mut filter = ptr::null_mut();
            assert_eq!(
                unsafe {
                    FwpmFilterGetByKey0(
                        cleanup.engine.0,
                        &package_block_key(family, layer),
                        &mut filter,
                    )
                },
                0
            );
            let filter_ref = unsafe { &*filter };
            assert_eq!(filter_ref.numFilterConditions, 1);
            assert_eq!(
                unsafe { (*filter_ref.filterCondition).conditionValue.r#type },
                FWP_SID
            );
            let mut allocation = filter.cast::<c_void>();
            unsafe {
                FwpmFreeMemory0(&mut allocation);
            }
        }
        let session = Engine::open(true).unwrap();
        let adapter = super::super::network::adapters()
            .unwrap()
            .into_iter()
            .find(|adapter| adapter.up && adapter.source(true).is_some())
            .expect("active IPv4 adapter");
        session
            .transaction(|| session.add_package_permits(family, adapter.interface_id, true))
            .unwrap();
        drop(session);
        println!("Package SID baseline and interface-scoped permits accepted by WFP");
    }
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
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(100)));
                        let mut request = [0u8; 1024];
                        if !matches!(stream.read(&mut request), Ok(n) if n > 0) {
                            continue;
                        }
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
                    "--show-error",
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
        for path in [&fixture, &helper] {
            for layer in 0..LAYERS.len() {
                let mut filter = ptr::null_mut();
                let code = unsafe {
                    FwpmFilterGetByKey0(
                        cleanup.policy.as_ref().unwrap().engine.0,
                        &block_key(path, layer),
                        &mut filter,
                    )
                };
                if !filter.is_null() {
                    let mut allocation = filter.cast::<c_void>();
                    unsafe {
                        FwpmFreeMemory0(&mut allocation);
                    }
                }
                assert_eq!(
                    code, FWP_E_FILTER_NOT_FOUND as u32,
                    "A persistent filter remained after disarm"
                );
            }
        }
        let reopened = std::time::Instant::now();
        while !can_connect(&fixture) {
            assert!(
                reopened.elapsed() < Duration::from_secs(3),
                "fixture must reconnect after removal of WFP rules"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        println!(
            "Fixture reconnected after filter removal in {:?}",
            reopened.elapsed()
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
    // This entry point runs only in the disposable executable copy spawned by
    // the integration test. The same sockets are reused after the policy change.
    #[test]
    #[ignore = "fixture process; invoked by elevated_established_flows"]
    fn established_flow_fixture() {
        use std::{
            io::{Read, Write},
            net::{SocketAddr, TcpStream, UdpSocket},
            time::Duration,
        };
        let tcp_address: SocketAddr = std::env::var("DEFENDTCLOD_FLOW_TCP")
            .unwrap()
            .parse()
            .unwrap();
        let udp_address: SocketAddr = std::env::var("DEFENDTCLOD_FLOW_UDP")
            .unwrap()
            .parse()
            .unwrap();
        let mut tcp = TcpStream::connect_timeout(&tcp_address, Duration::from_secs(3)).unwrap();
        tcp.set_write_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let udp = UdpSocket::bind(SocketAddr::new(udp_address.ip(), 0)).unwrap();
        udp.connect(udp_address).unwrap();
        tcp.write_all(b"A").unwrap();
        udp.send(b"A").unwrap();
        let mut command = [0u8; 1];
        std::io::stdin().read_exact(&mut command).unwrap();
        // B is sent only after the parent confirms WFP permit revocation.
        for _ in 0..12 {
            let _ = tcp.write_all(&command);
            let _ = udp.send(&command);
            std::thread::sleep(Duration::from_millis(15));
        }
    }

    #[test]
    #[ignore = "requires administrator rights; isolated TCP and UDP sockets"]
    fn elevated_established_flows() {
        use std::{
            io::{Read, Write},
            net::{IpAddr, SocketAddr, TcpListener, UdpSocket},
            os::windows::process::CommandExt,
            process::{Command, Stdio},
            time::{Duration, Instant},
        };
        use windows_sys::Win32::{
            NetworkManagement::IpHelper::{GetBestRoute2, MIB_IPFORWARD_ROW2},
            Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_INET},
        };
        fn loopback_luid(ip: IpAddr) -> u64 {
            unsafe {
                let mut address: SOCKADDR_INET = std::mem::zeroed();
                match ip {
                    IpAddr::V4(ip) => {
                        address.Ipv4.sin_family = AF_INET;
                        address.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
                    }
                    IpAddr::V6(ip) => {
                        address.Ipv6.sin6_family = AF_INET6;
                        address.Ipv6.sin6_addr.u.Byte = ip.octets();
                    }
                }
                let mut route: MIB_IPFORWARD_ROW2 = std::mem::zeroed();
                let mut selected: SOCKADDR_INET = std::mem::zeroed();
                assert_eq!(
                    GetBestRoute2(
                        ptr::null(),
                        0,
                        &address,
                        &address,
                        0,
                        &mut route,
                        &mut selected
                    ),
                    0
                );
                route.InterfaceLuid.Value
            }
        }
        let current = std::env::current_exe().unwrap();
        let fixture = current.with_file_name(format!(
            "defendtclod-established-flow-{}.exe",
            std::process::id()
        ));
        std::fs::copy(current, &fixture).unwrap();
        struct Cleanup {
            fixture: PathBuf,
            policy: Option<Policy>,
            child: Option<std::process::Child>,
        }
        impl Drop for Cleanup {
            fn drop(&mut self) {
                if let Some(child) = &mut self.child {
                    let _ = child.kill();
                    let _ = child.wait();
                }
                if let Some(policy) = &mut self.policy {
                    let _ = policy.disarm();
                }
                let _ = std::fs::remove_file(&self.fixture);
            }
        }
        let mut cleanup = Cleanup {
            fixture: fixture.clone(),
            policy: None,
            child: None,
        };
        for ip in ["127.0.0.1", "::1", "127.0.0.1", "::1", "127.0.0.1", "::1"]
            .map(|address| address.parse::<IpAddr>().unwrap())
        {
            let listener = TcpListener::bind(SocketAddr::new(ip, 0)).unwrap();
            listener.set_nonblocking(true).unwrap();
            let udp = UdpSocket::bind(SocketAddr::new(ip, 0)).unwrap();
            udp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            cleanup.policy = Some(Policy::arm(&[fixture.clone()]).unwrap());
            cleanup
                .policy
                .as_mut()
                .unwrap()
                .allow(loopback_luid(ip), ip.is_ipv4())
                .unwrap();
            cleanup.child = Some(
                Command::new(&fixture)
                    .args([
                        "--ignored",
                        "--exact",
                        "platform::windows::wfp::tests::established_flow_fixture",
                    ])
                    .env(
                        "DEFENDTCLOD_FLOW_TCP",
                        listener.local_addr().unwrap().to_string(),
                    )
                    .env(
                        "DEFENDTCLOD_FLOW_UDP",
                        udp.local_addr().unwrap().to_string(),
                    )
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .creation_flags(0x08000000)
                    .spawn()
                    .unwrap(),
            );
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut tcp = loop {
                match listener.accept() {
                    Ok((socket, _)) => break socket,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(10))
                    }
                    Err(error) => panic!("{} initial TCP connection denied: {error}", ip),
                }
            };
            tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut marker = [0u8; 1];
            tcp.read_exact(&mut marker).unwrap();
            assert_eq!(marker, *b"A");
            assert_eq!(udp.recv(&mut marker).unwrap(), 1);
            assert_eq!(marker, *b"A");
            let start = Instant::now();
            cleanup.policy.as_mut().unwrap().block().unwrap();
            let elapsed = start.elapsed();
            cleanup
                .child
                .as_mut()
                .unwrap()
                .stdin
                .take()
                .unwrap()
                .write_all(b"B")
                .unwrap();
            let child = cleanup.child.as_mut().unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if let Some(status) = child.try_wait().unwrap() {
                    assert!(status.success());
                    break;
                }
                assert!(Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(
                !matches!(tcp.read(&mut marker), Ok(n) if n > 0),
                "Established TCP delivered post-revocation payload over {ip}"
            );
            udp.set_read_timeout(Some(Duration::from_millis(500)))
                .unwrap();
            assert!(
                udp.recv(&mut marker).is_err(),
                "Established UDP delivered post-revocation payload over {ip}"
            );
            println!(
                "{ip}: TCP/UDP post-revocation payloads rejected; filter revocation {:?}",
                elapsed
            );
            cleanup.child.take();
            cleanup.policy.as_mut().unwrap().disarm().unwrap();
            cleanup.policy.take();
        }
    }
}

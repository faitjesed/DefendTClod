use crate::core::network::{Adapter, Signal};
use std::{
    ffi::{c_void, CStr},
    mem,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr,
    sync::Arc,
};
use windows_sys::Win32::{
    Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA, HANDLE},
    NetworkManagement::{
        IpHelper::*,
        Ndis::{IfOperStatusUp, NET_LUID_LH},
    },
    Networking::WinSock::*,
};

unsafe fn wide_string(pointer: *const u16) -> String {
    if pointer.is_null() {
        return String::new();
    }
    let mut length = 0;
    while *pointer.add(length) != 0 {
        length += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(pointer, length))
}

pub fn adapters() -> Result<Vec<Adapter>, String> {
    let mut size = 16_384u32;
    for _ in 0..3 {
        // The buffer must be suitably aligned for the native adapter structures.
        let mut buffer = vec![0u64; (size as usize + 7) / 8];
        let head = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        let result = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                GAA_FLAG_INCLUDE_ALL_INTERFACES
                    | GAA_FLAG_SKIP_ANYCAST
                    | GAA_FLAG_SKIP_MULTICAST
                    | GAA_FLAG_SKIP_DNS_SERVER,
                ptr::null(),
                head,
                &mut size,
            )
        };
        if result == ERROR_BUFFER_OVERFLOW {
            continue;
        }
        if result == ERROR_NO_DATA {
            return Ok(Vec::new());
        }
        if result != 0 {
            return Err(format!("GetAdaptersAddresses failed ({result})"));
        }
        let mut list = Vec::new();
        let mut current = head;
        unsafe {
            while let Some(row) = current.as_ref() {
                current = row.Next;
                if row.IfType == IF_TYPE_SOFTWARE_LOOPBACK || row.AdapterName.is_null() {
                    continue;
                }
                let mut addresses = Vec::new();
                let mut address = row.FirstUnicastAddress;
                while let Some(unicast) = address.as_ref() {
                    address = unicast.Next;
                    if unicast.DadState != IpDadStatePreferred
                        || unicast.Address.lpSockaddr.is_null()
                    {
                        continue;
                    }
                    let socket = unicast.Address.lpSockaddr;
                    let ip = match (*socket).sa_family {
                        AF_INET => {
                            let value = (*socket.cast::<SOCKADDR_IN>()).sin_addr.S_un.S_addr;
                            IpAddr::V4(Ipv4Addr::from(value.to_ne_bytes()))
                        }
                        AF_INET6 => {
                            let value = (*socket.cast::<SOCKADDR_IN6>()).sin6_addr.u.Byte;
                            IpAddr::V6(Ipv6Addr::from(value))
                        }
                        _ => continue,
                    };
                    if !ip.is_unspecified()
                        && !ip.is_loopback()
                        && !matches!(ip, IpAddr::V6(ip) if ip.is_unicast_link_local())
                        && !matches!(ip, IpAddr::V4(ip) if ip.is_link_local())
                    {
                        addresses.push(ip);
                    }
                }
                list.push(Adapter {
                    id: CStr::from_ptr(row.AdapterName.cast())
                        .to_string_lossy()
                        .into_owned(),
                    name: wide_string(row.FriendlyName),
                    description: wide_string(row.Description),
                    interface_id: row.Luid.Value,
                    up: row.OperStatus == IfOperStatusUp,
                    addresses,
                });
            }
        }
        list.sort_by(|first, second| {
            second
                .up
                .cmp(&first.up)
                .then_with(|| first.name.cmp(&second.name))
        });
        return Ok(list);
    }
    Err("Network adapter enumeration changed repeatedly".into())
}

fn sockaddr(ip: IpAddr) -> SOCKADDR_INET {
    unsafe {
        let mut address: SOCKADDR_INET = mem::zeroed();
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
        address
    }
}

pub fn route_matches(source: IpAddr, destination: IpAddr, adapter: &Adapter) -> bool {
    if source.is_ipv4() != destination.is_ipv4() {
        return false;
    }
    let source = sockaddr(source);
    let destination = sockaddr(destination);
    unsafe {
        let mut route: MIB_IPFORWARD_ROW2 = mem::zeroed();
        let mut selected: SOCKADDR_INET = mem::zeroed();
        let luid = NET_LUID_LH {
            Value: adapter.interface_id,
        };
        let result = GetBestRoute2(
            &luid,
            0,
            &source,
            &destination,
            0,
            &mut route,
            &mut selected,
        );
        result == 0 && route.InterfaceLuid.Value == adapter.interface_id
    }
}

pub struct NetworkEvents {
    pub signal: Arc<Signal>,
    registrations: Vec<usize>,
    pub error: Option<String>,
}

impl NetworkEvents {
    pub fn start() -> Arc<Self> {
        let signal = Arc::new(Signal::new());
        let context = Arc::as_ptr(&signal).cast::<c_void>();
        let mut registrations = Vec::new();
        let mut errors = Vec::new();
        let mut handle: HANDLE = ptr::null_mut();
        let code =
            unsafe { NotifyRouteChange2(AF_UNSPEC, Some(route_changed), context, 0, &mut handle) };
        if code == 0 {
            registrations.push(handle as usize);
        } else {
            errors.push(format!("route: {code}"));
        }
        handle = ptr::null_mut();
        let code = unsafe {
            NotifyIpInterfaceChange(AF_UNSPEC, Some(interface_changed), context, 0, &mut handle)
        };
        if code == 0 {
            registrations.push(handle as usize);
        } else {
            errors.push(format!("interface: {code}"));
        }
        handle = ptr::null_mut();
        let code = unsafe {
            NotifyUnicastIpAddressChange(AF_UNSPEC, Some(address_changed), context, 0, &mut handle)
        };
        if code == 0 {
            registrations.push(handle as usize);
        } else {
            errors.push(format!("address: {code}"));
        }
        let error = (!errors.is_empty())
            .then(|| format!("Network event registration failed: {}", errors.join(", ")));
        Arc::new(Self {
            signal,
            registrations,
            error,
        })
    }
}

impl Drop for NetworkEvents {
    fn drop(&mut self) {
        // Cancellation waits for callbacks before the Signal may be destroyed.
        for handle in self.registrations.drain(..) {
            unsafe {
                CancelMibChangeNotify2(handle as HANDLE);
            }
        }
    }
}

unsafe extern "system" fn route_changed(
    context: *const c_void,
    _: *const MIB_IPFORWARD_ROW2,
    _: MIB_NOTIFICATION_TYPE,
) {
    signal_change(context);
}
unsafe extern "system" fn interface_changed(
    context: *const c_void,
    _: *const MIB_IPINTERFACE_ROW,
    _: MIB_NOTIFICATION_TYPE,
) {
    signal_change(context);
}
unsafe extern "system" fn address_changed(
    context: *const c_void,
    _: *const MIB_UNICASTIPADDRESS_ROW,
    _: MIB_NOTIFICATION_TYPE,
) {
    signal_change(context);
}
unsafe fn signal_change(context: *const c_void) {
    if let Some(signal) = context.cast::<Signal>().as_ref() {
        signal.network_changed();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    #[ignore]
    fn elevated_windows_event_subscriptions() {
        let network = NetworkEvents::start();
        assert!(network.error.is_none(), "{:?}", network.error);
        let events = crate::platform::ProcessEvents::start(network.signal.clone())
            .expect("register ETW process events");
        let previous = network.signal.process_epoch();
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        let status =
            std::process::Command::new(std::path::PathBuf::from(root).join(r"System32\cmd.exe"))
                .args(["/d", "/c", "exit 0"])
                .status()
                .unwrap();
        assert!(status.success());
        for _ in 0..50 {
            if network.signal.process_epoch() > previous {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(events.running(), "ETW consumer must be running");
        assert!(
            network.signal.process_epoch() > previous,
            "Windows must deliver the process-start event"
        );
    }
}

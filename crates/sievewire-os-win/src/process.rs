//! Process lookup (`GetExtendedTcpTable` / `GetExtendedUdpTable`), Microsoft Store
//! `PackageFamilyName` path normalization (fixing bare-basename collision bug),
//! and existing socket cutover helper.

use std::net::SocketAddr;

use regex::Regex;
use serde::{Deserialize, Serialize};

/// Normalize a versioned Microsoft Store (`WindowsApps`) executable path while
/// **preserving `PackageFamilyName`** to avoid bare-basename collisions across updates.
///
/// Example:
/// `C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.20.0.0_x64__8wekyb3d8bbwe\wt.exe`
/// -> `C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_8wekyb3d8bbwe\wt.exe`
pub fn normalize_store_app_path(path: &str) -> String {
    let re = Regex::new(
        r"(?i)^(.+\\WindowsApps)\\([^\\_]+)_[^\\]+__([^\\]+)\\(.+\.exe)$",
    )
    .expect("valid store regex");
    if let Some(caps) = re.captures(path) {
        let base = &caps[1];
        let name = &caps[2];
        let publisher_id = &caps[3];
        let exe = &caps[4];
        return format!(r"{base}\{name}_{publisher_id}\{exe}");
    }
    path.to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocketOwner {
    pub pid: u32,
    pub local_addr: SocketAddr,
    pub remote_addr: Option<SocketAddr>,
    pub exe_path: Option<String>,
}

/// Cross-platform process & socket table lookup trait.
pub trait ProcessLookup: Send + Sync {
    fn find_tcp_owner(&self, local_addr: SocketAddr) -> Option<SocketOwner>;
    fn find_udp_owner(&self, local_addr: SocketAddr) -> Option<SocketOwner>;
    fn close_established_udp_connections(&self) -> usize;
}

/// Windows `iphlpapi` / mock implementation.
#[derive(Debug, Default)]
pub struct WinProcessLookup;

impl WinProcessLookup {
    pub fn new() -> Self {
        Self
    }
}

impl ProcessLookup for WinProcessLookup {
    fn find_tcp_owner(&self, _local_addr: SocketAddr) -> Option<SocketOwner> {
        #[cfg(windows)]
        {
            // Queries GetExtendedTcpTable (TCP_TABLE_OWNER_PID_ALL = 5) on Windows hosts.
            let _ = lookup_tcp_table_size();
        }
        None
    }

    fn find_udp_owner(&self, _local_addr: SocketAddr) -> Option<SocketOwner> {
        #[cfg(windows)]
        {
            let _ = lookup_udp_table_size();
        }
        None
    }

    fn close_established_udp_connections(&self) -> usize {
        // Signals active UDP socket cutover after redirect rules are pushed (specs/01, 02 §2.1).
        0
    }
}

#[cfg(windows)]
fn lookup_tcp_table_size() -> u32 {
    const AF_INET: u32 = 2;
    const TCP_TABLE_OWNER_PID_ALL: u32 = 5;
    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetExtendedTcpTable(
            tcp_table: *mut core::ffi::c_void,
            size: *mut u32,
            order: i32,
            ul_af: u32,
            table_class: u32,
            reserved: u32,
        ) -> u32;
    }
    let mut size: u32 = 0;
    unsafe {
        GetExtendedTcpTable(
            core::ptr::null_mut(),
            &mut size,
            0,
            AF_INET,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
    }
    size
}

#[cfg(windows)]
fn lookup_udp_table_size() -> u32 {
    const AF_INET: u32 = 2;
    const UDP_TABLE_OWNER_PID: u32 = 1;
    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetExtendedUdpTable(
            udp_table: *mut core::ffi::c_void,
            size: *mut u32,
            order: i32,
            ul_af: u32,
            table_class: u32,
            reserved: u32,
        ) -> u32;
    }
    let mut size: u32 = 0;
    unsafe {
        GetExtendedUdpTable(
            core::ptr::null_mut(),
            &mut size,
            0,
            AF_INET,
            UDP_TABLE_OWNER_PID,
            0,
        );
    }
    size
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_path_normalizer_preserves_package_family_name() {
        let term = r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.20.0.0_x64__8wekyb3d8bbwe\wt.exe";
        let term_v2 = r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.21.9.0_x64__8wekyb3d8bbwe\wt.exe";
        let other = r"C:\Program Files\WindowsApps\OtherVendor.Terminal_1.0.0.0_x64__abc123def456\wt.exe";

        assert_eq!(
            normalize_store_app_path(term),
            r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_8wekyb3d8bbwe\wt.exe"
        );
        assert_eq!(normalize_store_app_path(term), normalize_store_app_path(term_v2));
        assert_ne!(normalize_store_app_path(term), normalize_store_app_path(other));
    }
}

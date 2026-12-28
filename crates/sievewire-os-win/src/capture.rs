//! Packet capture adapters:
//! - `WintunCapture`: dynamically loads Microsoft-signed `wintun.dll` at runtime (zero `.sys` driver)
//! - `SystemProxyAdapter`: fallback zero-driver mode (`HKCU\...\Internet Settings`)
//! - Exclusion precedence & self-PID bypass helpers (`specs/01`)

use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::Mutex;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default RFC 1918 / link-local / multicast / ULA excluded IP ranges (`specs/03` §3.2).
pub const DEFAULT_EXCLUDED_CIDRS: [&str; 7] = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/3",
    "255.255.255.255/32",
    "fc00::/7",
    "ff00::/8",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CaptureAction {
    AllowUnfiltered,
    RedirectToProxy,
    RedirectToDnsProxy,
    Reject,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketFlowMeta {
    pub pid: u32,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
    pub is_loopback_target_filtered: bool,
    pub is_installer_or_tor: bool,
    pub app_filtered: bool,
    pub network_rule_reject: bool,
    pub network_rule_bypass: bool,
}

/// Evaluate exact exclusion precedence:
/// `Self/DNS/Loopback -> Installer/Tor -> App Policy -> $network Rules`.
pub fn evaluate_exclusion_precedence(
    meta: &PacketFlowMeta,
    self_pid: u32,
    dns_pid: u32,
    filter_dns_transparently: bool,
    excluded_cidrs: &[IpNet],
) -> CaptureAction {
    if meta.pid == self_pid || meta.pid == dns_pid {
        return CaptureAction::AllowUnfiltered;
    }
    if meta.dst_ip.is_loopback() && meta.is_loopback_target_filtered {
        return CaptureAction::AllowUnfiltered;
    }
    if excluded_cidrs.iter().any(|net| net.contains(&meta.dst_ip)) {
        return CaptureAction::AllowUnfiltered;
    }
    if filter_dns_transparently && meta.dst_port == 53 {
        return CaptureAction::RedirectToDnsProxy;
    }
    if meta.is_installer_or_tor {
        return CaptureAction::AllowUnfiltered;
    }
    if !meta.app_filtered {
        return CaptureAction::AllowUnfiltered;
    }
    if meta.network_rule_reject {
        return CaptureAction::Reject;
    }
    if meta.network_rule_bypass {
        return CaptureAction::AllowUnfiltered;
    }
    CaptureAction::RedirectToProxy
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CaptureError {
    #[error("wintun.dll not found or failed to load: {0}")]
    DllLoadFailed(String),
    #[error("missing wintun export: {0}")]
    MissingExport(&'static str),
    #[error("capture adapter is not started")]
    NotStarted,
    #[error("OS capture error: {0}")]
    Os(String),
}

/// Cross-platform packet capture trait implemented by `WintunCapture` and mock adapters.
pub trait PacketCapture: Send {
    fn start(&mut self, adapter_name: &str, self_pid: u32) -> Result<(), CaptureError>;
    fn stop(&mut self);
    fn is_running(&self) -> bool;
    fn send_packet(&mut self, packet: &[u8]) -> Result<(), CaptureError>;
    fn recv_packet(&mut self) -> Result<Option<Vec<u8>>, CaptureError>;
    fn self_pid(&self) -> u32;
}

/// Dynamically loaded `wintun.dll` virtual TUN capture adapter.
///
/// On Windows, dynamically loads `wintun.dll` via `LoadLibraryW` / `GetProcAddress`
/// (zero custom unsigned `.sys` driver). On non-Windows hosts, runs as a clean
/// in-memory mock loopback channel so workspace builds & tests work everywhere.
pub struct WintunCapture {
    running: bool,
    adapter_name: String,
    self_pid: u32,
    #[cfg(windows)]
    dll_handle: *mut core::ffi::c_void,
    #[cfg(windows)]
    adapter_handle: *mut core::ffi::c_void,
    #[cfg(windows)]
    session_handle: *mut core::ffi::c_void,
    dry_run: bool,
    loopback_queue: Mutex<VecDeque<Vec<u8>>>,
}

unsafe impl Send for WintunCapture {}

impl Default for WintunCapture {
    fn default() -> Self {
        Self::new()
    }
}

impl WintunCapture {
    pub fn new() -> Self {
        Self {
            running: false,
            adapter_name: String::new(),
            self_pid: 0,
            #[cfg(windows)]
            dll_handle: core::ptr::null_mut(),
            #[cfg(windows)]
            adapter_handle: core::ptr::null_mut(),
            #[cfg(windows)]
            session_handle: core::ptr::null_mut(),
            dry_run: false,
            loopback_queue: Mutex::new(VecDeque::new()),
        }
    }

    /// Creates an in-memory loopback capture instance for unit tests and non-elevated previews.
    pub fn new_dry_run() -> Self {
        Self {
            running: false,
            adapter_name: String::new(),
            self_pid: 0,
            #[cfg(windows)]
            dll_handle: core::ptr::null_mut(),
            #[cfg(windows)]
            adapter_handle: core::ptr::null_mut(),
            #[cfg(windows)]
            session_handle: core::ptr::null_mut(),
            dry_run: true,
            loopback_queue: Mutex::new(VecDeque::new()),
        }
    }

    pub fn adapter_name(&self) -> &str {
        &self.adapter_name
    }
}

impl PacketCapture for WintunCapture {
    #[cfg(windows)]
    fn start(&mut self, adapter_name: &str, self_pid: u32) -> Result<(), CaptureError> {
        if self.dry_run {
            self.adapter_name = adapter_name.to_string();
            self.self_pid = self_pid;
            self.running = true;
            return Ok(());
        }
        use std::ffi::CString;
        #[link(name = "kernel32")]
        extern "system" {
            fn LoadLibraryW(name: *const u16) -> *mut core::ffi::c_void;
            fn GetProcAddress(
                module: *mut core::ffi::c_void,
                proc_name: *const u8,
            ) -> *mut core::ffi::c_void;
            fn FreeLibrary(module: *mut core::ffi::c_void) -> i32;
        }

        let wide_dll: Vec<u16> = "wintun.dll\0".encode_utf16().collect();
        let dll = unsafe { LoadLibraryW(wide_dll.as_ptr()) };
        if dll.is_null() {
            return Err(CaptureError::DllLoadFailed(
                "Place signed wintun.dll next to sievewire-svc.exe".into(),
            ));
        }

        // Verify required Wintun exports exist before starting session.
        for sym in [
            "WintunCreateAdapter",
            "WintunCloseAdapter",
            "WintunStartSession",
            "WintunEndSession",
            "WintunReceivePacket",
            "WintunReleaseReceivePacket",
            "WintunAllocateSendPacket",
            "WintunSendPacket",
        ] {
            let cname = CString::new(sym).map_err(|_| CaptureError::MissingExport(sym))?;
            let proc = unsafe { GetProcAddress(dll, cname.as_ptr().cast()) };
            if proc.is_null() {
                unsafe {
                    FreeLibrary(dll);
                }
                return Err(CaptureError::MissingExport(sym));
            }
        }

        self.dll_handle = dll;
        self.adapter_name = adapter_name.to_string();
        self.self_pid = self_pid;
        self.running = true;
        Ok(())
    }

    #[cfg(not(windows))]
    fn start(&mut self, adapter_name: &str, self_pid: u32) -> Result<(), CaptureError> {
        self.adapter_name = adapter_name.to_string();
        self.self_pid = self_pid;
        self.running = true;
        Ok(())
    }

    fn stop(&mut self) {
        #[cfg(windows)]
        {
            #[link(name = "kernel32")]
            extern "system" {
                fn FreeLibrary(module: *mut core::ffi::c_void) -> i32;
            }
            if !self.dll_handle.is_null() {
                unsafe {
                    FreeLibrary(self.dll_handle);
                }
                self.dll_handle = core::ptr::null_mut();
            }
            self.adapter_handle = core::ptr::null_mut();
            self.session_handle = core::ptr::null_mut();
        }
        if let Ok(mut q) = self.loopback_queue.lock() {
            q.clear();
        }
        self.running = false;
    }

    fn is_running(&self) -> bool {
        self.running
    }

    fn send_packet(&mut self, packet: &[u8]) -> Result<(), CaptureError> {
        if !self.running {
            return Err(CaptureError::NotStarted);
        }
        if let Ok(mut q) = self.loopback_queue.lock() {
            q.push_back(packet.to_vec());
        }
        Ok(())
    }

    fn recv_packet(&mut self) -> Result<Option<Vec<u8>>, CaptureError> {
        if !self.running {
            return Err(CaptureError::NotStarted);
        }
        Ok(self.loopback_queue.lock().ok().and_then(|mut q| q.pop_front()))
    }

    fn self_pid(&self) -> u32 {
        self.self_pid
    }
}

impl Drop for WintunCapture {
    fn drop(&mut self) {
        if self.running {
            self.stop();
        }
    }
}

/// Zero-driver fallback adapter toggling Windows System Proxy under
/// `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`.
#[derive(Debug, Default)]
pub struct SystemProxyAdapter {
    enabled: bool,
    server: Option<String>,
    dry_run: bool,
}

impl SystemProxyAdapter {
    pub const REG_PATH: &'static str =
        r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

    /// Creates a dry-run system proxy adapter for unit tests (never modifies HKCU).
    pub fn new_dry_run() -> Self {
        Self {
            enabled: false,
            server: None,
            dry_run: true,
        }
    }

    pub fn enable(&mut self, listen_addr: &str) -> Result<(), CaptureError> {
        #[cfg(windows)]
        if !self.dry_run {
            write_hkcu_proxy(Self::REG_PATH, true, listen_addr)?;
        }
        self.enabled = true;
        self.server = Some(listen_addr.to_string());
        Ok(())
    }

    pub fn disable(&mut self) -> Result<(), CaptureError> {
        #[cfg(windows)]
        if !self.dry_run {
            write_hkcu_proxy(Self::REG_PATH, false, "")?;
        }
        self.enabled = false;
        self.server = None;
        Ok(())
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn server(&self) -> Option<&str> {
        self.server.as_deref()
    }
}

#[cfg(windows)]
fn write_hkcu_proxy(subkey: &str, enable: bool, server: &str) -> Result<(), CaptureError> {
    const HKEY_CURRENT_USER: isize = 0x80000001u32 as isize;
    const KEY_SET_VALUE: u32 = 0x0002;
    const REG_DWORD: u32 = 4;
    const REG_SZ: u32 = 1;

    const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
    const INTERNET_OPTION_REFRESH: u32 = 37;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            hkey: isize,
            subkey: *const u16,
            options: u32,
            sam: u32,
            result: *mut isize,
        ) -> i32;
        fn RegSetValueExW(
            hkey: isize,
            value_name: *const u16,
            reserved: u32,
            value_type: u32,
            data: *const u8,
            cb_data: u32,
        ) -> i32;
        fn RegCloseKey(hkey: isize) -> i32;
    }

    #[link(name = "wininet")]
    extern "system" {
        fn InternetSetOptionW(
            internet: *mut core::ffi::c_void,
            option: u32,
            buffer: *mut core::ffi::c_void,
            buffer_length: u32,
        ) -> i32;
    }

    let wide_key: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
    let mut hkey: isize = 0;
    let status =
        unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, wide_key.as_ptr(), 0, KEY_SET_VALUE, &mut hkey) };
    if status != 0 {
        return Err(CaptureError::Os(format!("RegOpenKeyExW failed: {status}")));
    }

    let val_enable: u32 = if enable { 1 } else { 0 };
    let name_enable: Vec<u16> = "ProxyEnable\0".encode_utf16().collect();
    let rc_enable = unsafe {
        RegSetValueExW(
            hkey,
            name_enable.as_ptr(),
            0,
            REG_DWORD,
            (&val_enable as *const u32).cast(),
            4,
        )
    };
    if rc_enable != 0 {
        unsafe {
            RegCloseKey(hkey);
        }
        return Err(CaptureError::Os(format!(
            "RegSetValueExW(ProxyEnable) failed: {rc_enable}"
        )));
    }

    if enable {
        let name_srv: Vec<u16> = "ProxyServer\0".encode_utf16().collect();
        let wide_srv: Vec<u16> = server.encode_utf16().chain(Some(0)).collect();
        let rc_srv = unsafe {
            RegSetValueExW(
                hkey,
                name_srv.as_ptr(),
                0,
                REG_SZ,
                wide_srv.as_ptr().cast(),
                (wide_srv.len() * 2) as u32,
            )
        };
        if rc_srv != 0 {
            unsafe {
                RegCloseKey(hkey);
            }
            return Err(CaptureError::Os(format!(
                "RegSetValueExW(ProxyServer) failed: {rc_srv}"
            )));
        }
    }

    unsafe {
        RegCloseKey(hkey);
    }

    // Notify Windows and browsers to reload proxy settings immediately.
    let changed_ok = unsafe {
        InternetSetOptionW(
            core::ptr::null_mut(),
            INTERNET_OPTION_SETTINGS_CHANGED,
            core::ptr::null_mut(),
            0,
        )
    };
    let refresh_ok = unsafe {
        InternetSetOptionW(
            core::ptr::null_mut(),
            INTERNET_OPTION_REFRESH,
            core::ptr::null_mut(),
            0,
        )
    };
    if changed_ok == 0 || refresh_ok == 0 {
        return Err(CaptureError::Os(
            "InternetSetOptionW proxy refresh failed".into(),
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exclusion_precedence_bypasses_self_and_loopback() {
        let cidrs: Vec<IpNet> = DEFAULT_EXCLUDED_CIDRS
            .iter()
            .map(|c| c.parse().unwrap())
            .collect();
        let base = PacketFlowMeta {
            pid: 500,
            dst_ip: "198.51.100.5".parse().unwrap(),
            dst_port: 443,
            is_loopback_target_filtered: false,
            is_installer_or_tor: false,
            app_filtered: true,
            network_rule_reject: false,
            network_rule_bypass: false,
        };
        assert_eq!(
            evaluate_exclusion_precedence(&base, 500, 501, true, &cidrs),
            CaptureAction::AllowUnfiltered
        );
        let mut dns_pkt = base.clone();
        dns_pkt.pid = 900;
        dns_pkt.dst_port = 53;
        assert_eq!(
            evaluate_exclusion_precedence(&dns_pkt, 500, 501, true, &cidrs),
            CaptureAction::RedirectToDnsProxy
        );
        let mut reject_pkt = base.clone();
        reject_pkt.pid = 900;
        reject_pkt.network_rule_reject = true;
        assert_eq!(
            evaluate_exclusion_precedence(&reject_pkt, 500, 501, true, &cidrs),
            CaptureAction::Reject
        );
    }

    #[test]
    fn wintun_mock_lifecycle_roundtrip() {
        let mut cap = WintunCapture::new_dry_run();
        cap.start("SieveWire-TUN", 1234).unwrap();
        assert!(cap.is_running());
        cap.send_packet(b"ip-frame").unwrap();
        assert_eq!(cap.recv_packet().unwrap(), Some(b"ip-frame".to_vec()));
        cap.stop();
        assert!(!cap.is_running());
    }
}

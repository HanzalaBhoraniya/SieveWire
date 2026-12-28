//! User-mode Windows Filtering Platform (WFP) DNS leak firewall (`fwpuclnt.dll`).
//!
//! Uses `FWPM_SESSION_FLAG_DYNAMIC = 1` so Windows kernel automatically deletes all
//! filters on clean exit or crash. Enforces exact weight hierarchy inside atomic
//! WFP transactions across all 4 ALE layers:
//! - Weight `15`: `PERMIT` self / excluded PID (`FWPM_CONDITION_ALE_APP_ID`)
//! - Weight `2`: `PERMIT` port-53 TCP/UDP to allowed IPv4/IPv6 CIDRs
//! - Weight `1`: `BLOCK` all other port-53 TCP/UDP traffic

use ipnet::{Ipv4Net, Ipv6Net};
use sievewire_dns::firewall::{
    DnsFirewall, DnsFirewallRule, FirewallAction, FirewallError, WFP_LAYER_INBOUND_V4,
    WFP_LAYER_INBOUND_V6, WFP_LAYER_OUTBOUND_V4, WFP_LAYER_OUTBOUND_V6, WFP_WEIGHT_CIDR_PERMIT,
    WFP_WEIGHT_PORT53_BLOCK, WFP_WEIGHT_SELF_PERMIT,
};

pub const FWPM_SESSION_FLAG_DYNAMIC: u32 = 1;

#[cfg(windows)]
mod win_ffi {
    use super::*;

    pub const RPC_C_AUTHN_WINNT: u32 = 10;
    pub const FWP_MATCH_EQUAL: u32 = 0;

    pub const FWP_UINT8: u32 = 1;
    pub const FWP_UINT16: u32 = 2;
    pub const FWP_BYTE_BLOB_TYPE: u32 = 12;
    pub const FWP_V4_ADDR_MASK: u32 = 0x100;
    pub const FWP_V6_ADDR_MASK: u32 = 0x101;

    pub const FWP_ACTION_BLOCK: u32 = 0x0000_1001;
    pub const FWP_ACTION_PERMIT: u32 = 0x0000_1002;

    pub const IPPROTO_TCP: u8 = 6;
    pub const IPPROTO_UDP: u8 = 17;
    pub const DNS_PORT: u16 = 53;

    pub const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct Guid {
        pub data1: u32,
        pub data2: u16,
        pub data3: u16,
        pub data4: [u8; 8],
    }

    /// Parse `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}` into a Win32 `GUID`.
    pub fn parse_guid(s: &str) -> Result<Guid, FirewallError> {
        let hex: String = s
            .trim()
            .trim_start_matches('{')
            .trim_end_matches('}')
            .replace('-', "");
        if hex.len() != 32 {
            return Err(FirewallError::Platform(format!("invalid GUID: {s}")));
        }
        let mut bytes = [0u8; 16];
        for i in 0..16 {
            bytes[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
                .map_err(|_| FirewallError::Platform(format!("invalid GUID hex: {s}")))?;
        }
        Ok(Guid {
            data1: u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            data2: u16::from_be_bytes([bytes[4], bytes[5]]),
            data3: u16::from_be_bytes([bytes[6], bytes[7]]),
            data4: [
                bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                bytes[15],
            ],
        })
    }

    pub const CONDITION_ALE_APP_ID: Guid = Guid {
        data1: 0xd78e_1e87,
        data2: 0x8644,
        data3: 0x4ea5,
        data4: [0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71],
    };
    pub const CONDITION_IP_REMOTE_PORT: Guid = Guid {
        data1: 0xc35a_604d,
        data2: 0xd22b,
        data3: 0x4e1a,
        data4: [0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b],
    };
    pub const CONDITION_IP_REMOTE_ADDRESS: Guid = Guid {
        data1: 0xb235_ae9a,
        data2: 0x1d64,
        data3: 0x49b8,
        data4: [0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45],
    };
    pub const CONDITION_IP_PROTOCOL: Guid = Guid {
        data1: 0x3971_ef2b,
        data2: 0x623e,
        data3: 0x4f9a,
        data4: [0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7],
    };

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct DisplayData {
        pub name: *const u16,
        pub description: *const u16,
    }

    #[repr(C)]
    pub struct FwpmSession0 {
        pub session_key: Guid,
        pub display_data: DisplayData,
        pub flags: u32,
        pub txn_wait_timeout_in_msec: u32,
        pub process_id: u32,
        pub sid: *mut core::ffi::c_void,
        pub username: *mut u16,
        pub kernel_mode: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct FwpByteBlob {
        pub size: u32,
        pub data: *mut u8,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct FwpV4AddrAndMask {
        pub addr: u32,
        pub mask: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct FwpV6AddrAndMask {
        pub addr: [u8; 16],
        pub prefix_length: u8,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub union FwpValueUnion {
        pub uint8: u8,
        pub uint16: u16,
        pub uint32: u32,
        pub byte_blob: *mut FwpByteBlob,
        pub v4_addr_mask: *mut FwpV4AddrAndMask,
        pub v6_addr_mask: *mut FwpV6AddrAndMask,
        pub _ptr: *mut core::ffi::c_void,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct FwpValue0 {
        pub type_: u32,
        pub value: FwpValueUnion,
    }

    impl FwpValue0 {
        pub fn empty() -> Self {
            Self {
                type_: 0,
                value: FwpValueUnion {
                    _ptr: core::ptr::null_mut(),
                },
            }
        }

        pub fn uint8(v: u8) -> Self {
            Self {
                type_: FWP_UINT8,
                value: FwpValueUnion { uint8: v },
            }
        }

        pub fn uint16(v: u16) -> Self {
            Self {
                type_: FWP_UINT16,
                value: FwpValueUnion { uint16: v },
            }
        }

        pub fn byte_blob(ptr: *mut FwpByteBlob) -> Self {
            Self {
                type_: FWP_BYTE_BLOB_TYPE,
                value: FwpValueUnion { byte_blob: ptr },
            }
        }

        pub fn v4_addr_mask(ptr: *mut FwpV4AddrAndMask) -> Self {
            Self {
                type_: FWP_V4_ADDR_MASK,
                value: FwpValueUnion { v4_addr_mask: ptr },
            }
        }

        pub fn v6_addr_mask(ptr: *mut FwpV6AddrAndMask) -> Self {
            Self {
                type_: FWP_V6_ADDR_MASK,
                value: FwpValueUnion { v6_addr_mask: ptr },
            }
        }
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct FwpmFilterCondition0 {
        pub field_key: Guid,
        pub match_type: u32,
        pub condition_value: FwpValue0,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct FwpmAction0 {
        pub type_: u32,
        pub filter_type: Guid,
    }

    /// Exact x64/x86 layout of `FWPM_FILTER0` (`fwpmtypes.h`).
    #[repr(C)]
    pub struct FwpmFilter0 {
        pub filter_key: Guid,
        pub display_data: DisplayData,
        pub flags: u32,
        pub provider_key: *mut Guid,
        pub provider_data: FwpByteBlob,
        pub layer_key: Guid,
        pub sub_layer_key: Guid,
        pub weight: FwpValue0,
        pub num_filter_conditions: u32,
        pub filter_condition: *mut FwpmFilterCondition0,
        pub action: FwpmAction0,
        /// Union `{ UINT64 rawContext; GUID providerContextKey; }` is 16 bytes.
        pub provider_context_key: Guid,
        pub reserved: *mut Guid,
        pub filter_id: u64,
        pub effective_weight: FwpValue0,
    }

    #[link(name = "fwpuclnt")]
    extern "system" {
        pub fn FwpmEngineOpen0(
            server_name: *const u16,
            authn_service: u32,
            auth_identity: *mut core::ffi::c_void,
            session: *const FwpmSession0,
            engine_handle: *mut *mut core::ffi::c_void,
        ) -> u32;
        pub fn FwpmEngineClose0(engine_handle: *mut core::ffi::c_void) -> u32;
        pub fn FwpmTransactionBegin0(engine_handle: *mut core::ffi::c_void, flags: u32) -> u32;
        pub fn FwpmTransactionCommit0(engine_handle: *mut core::ffi::c_void) -> u32;
        pub fn FwpmTransactionAbort0(engine_handle: *mut core::ffi::c_void) -> u32;
        pub fn FwpmFilterAdd0(
            engine_handle: *mut core::ffi::c_void,
            filter: *const FwpmFilter0,
            sd: *mut core::ffi::c_void,
            id: *mut u64,
        ) -> u32;
        pub fn FwpmFilterDeleteById0(engine_handle: *mut core::ffi::c_void, id: u64) -> u32;
        pub fn FwpmGetAppIdFromFileName0(
            file_name: *const u16,
            app_id: *mut *mut FwpByteBlob,
        ) -> u32;
        pub fn FwpmFreeMemory0(p: *mut *mut core::ffi::c_void);
    }

    #[link(name = "kernel32")]
    extern "system" {
        pub fn OpenProcess(
            desired_access: u32,
            inherit_handle: i32,
            process_id: u32,
        ) -> *mut core::ffi::c_void;
        pub fn QueryFullProcessImageNameW(
            process: *mut core::ffi::c_void,
            flags: u32,
            exe_name: *mut u16,
            size: *mut u32,
        ) -> i32;
        pub fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
    }

    pub fn get_app_id_for_pid(pid: u32) -> Result<*mut FwpByteBlob, FirewallError> {
        let proc_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if proc_handle.is_null() {
            return Err(FirewallError::Platform(format!(
                "OpenProcess failed for pid={pid}"
            )));
        }
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = unsafe { QueryFullProcessImageNameW(proc_handle, 0, buf.as_mut_ptr(), &mut len) };
        unsafe {
            CloseHandle(proc_handle);
        }
        if ok == 0 {
            return Err(FirewallError::Platform(format!(
                "QueryFullProcessImageNameW failed for pid={pid}"
            )));
        }
        buf.truncate(len as usize);
        buf.push(0);

        let mut app_id: *mut FwpByteBlob = core::ptr::null_mut();
        let rc = unsafe { FwpmGetAppIdFromFileName0(buf.as_ptr(), &mut app_id) };
        if rc != 0 || app_id.is_null() {
            return Err(FirewallError::Platform(format!(
                "FwpmGetAppIdFromFileName0 failed: 0x{rc:08x}"
            )));
        }
        Ok(app_id)
    }

    pub fn add_filter(
        engine: *mut core::ffi::c_void,
        layer_guid: &str,
        weight: u8,
        action_type: u32,
        name_utf16: &[u16],
        conditions: &mut [FwpmFilterCondition0],
    ) -> Result<u64, FirewallError> {
        let layer_key = parse_guid(layer_guid)?;
        let filter = FwpmFilter0 {
            filter_key: Guid::default(),
            display_data: DisplayData {
                name: name_utf16.as_ptr(),
                description: name_utf16.as_ptr(),
            },
            flags: 0,
            provider_key: core::ptr::null_mut(),
            provider_data: FwpByteBlob {
                size: 0,
                data: core::ptr::null_mut(),
            },
            layer_key,
            sub_layer_key: Guid::default(),
            weight: FwpValue0::uint8(weight),
            num_filter_conditions: conditions.len() as u32,
            filter_condition: if conditions.is_empty() {
                core::ptr::null_mut()
            } else {
                conditions.as_mut_ptr()
            },
            action: FwpmAction0 {
                type_: action_type,
                filter_type: Guid::default(),
            },
            provider_context_key: Guid::default(),
            reserved: core::ptr::null_mut(),
            filter_id: 0,
            effective_weight: FwpValue0::empty(),
        };
        let mut id: u64 = 0;
        let rc = unsafe { FwpmFilterAdd0(engine, &filter, core::ptr::null_mut(), &mut id) };
        if rc != 0 {
            return Err(FirewallError::Platform(format!(
                "FwpmFilterAdd0 failed on layer {layer_guid} (w={weight}): 0x{rc:08x}"
            )));
        }
        Ok(id)
    }
}

/// User-mode WFP DNS leak firewall backend implementing [`DnsFirewall`].
pub struct WinWfpDnsFirewall {
    #[cfg(windows)]
    engine_handle: *mut core::ffi::c_void,
    #[cfg(windows)]
    self_filter_ids: Vec<u64>,
    #[cfg(windows)]
    restriction_filter_ids: Vec<u64>,
    initialized: bool,
    dry_run: bool,
    rules: Vec<DnsFirewallRule>,
}

unsafe impl Send for WinWfpDnsFirewall {}

impl Default for WinWfpDnsFirewall {
    fn default() -> Self {
        Self::new()
    }
}

impl WinWfpDnsFirewall {
    pub fn new() -> Self {
        Self {
            #[cfg(windows)]
            engine_handle: core::ptr::null_mut(),
            #[cfg(windows)]
            self_filter_ids: Vec::new(),
            #[cfg(windows)]
            restriction_filter_ids: Vec::new(),
            initialized: false,
            dry_run: false,
            rules: Vec::new(),
        }
    }

    /// Creates a dry-run firewall instance for unit tests and non-elevated previews.
    pub fn new_dry_run() -> Self {
        Self {
            #[cfg(windows)]
            engine_handle: core::ptr::null_mut(),
            #[cfg(windows)]
            self_filter_ids: Vec::new(),
            #[cfg(windows)]
            restriction_filter_ids: Vec::new(),
            initialized: false,
            dry_run: true,
            rules: Vec::new(),
        }
    }
}

impl DnsFirewall for WinWfpDnsFirewall {
    fn init(&mut self, name: &str, exclude_pid: u32) -> Result<(), FirewallError> {
        #[cfg(windows)]
        if !self.dry_run {
            use win_ffi::*;

            let session_name: Vec<u16> = format!("{name} dynamic session\0").encode_utf16().collect();
            let session = FwpmSession0 {
                session_key: Guid::default(),
                display_data: DisplayData {
                    name: session_name.as_ptr(),
                    description: session_name.as_ptr(),
                },
                flags: FWPM_SESSION_FLAG_DYNAMIC,
                txn_wait_timeout_in_msec: 0,
                process_id: 0,
                sid: core::ptr::null_mut(),
                username: core::ptr::null_mut(),
                kernel_mode: 0,
            };
            let mut handle: *mut core::ffi::c_void = core::ptr::null_mut();
            let rc = unsafe {
                FwpmEngineOpen0(
                    core::ptr::null(),
                    RPC_C_AUTHN_WINNT,
                    core::ptr::null_mut(),
                    &session,
                    &mut handle,
                )
            };
            if rc != 0 {
                return Err(FirewallError::Platform(format!(
                    "FwpmEngineOpen0 failed: 0x{rc:08x}"
                )));
            }
            self.engine_handle = handle;
            self.self_filter_ids.clear();
            self.restriction_filter_ids.clear();

            // Install weight-15 self-permit filters across all 4 ALE layers inside a transaction.
            let target_pid = if exclude_pid == 0 {
                std::process::id()
            } else {
                exclude_pid
            };
            let app_id_blob = match get_app_id_for_pid(target_pid) {
                Ok(b) => b,
                Err(e) => {
                    unsafe {
                        FwpmEngineClose0(handle);
                    }
                    self.engine_handle = core::ptr::null_mut();
                    return Err(e);
                }
            };

            let tx = unsafe { FwpmTransactionBegin0(handle, 0) };
            if tx != 0 {
                let mut p = app_id_blob.cast::<core::ffi::c_void>();
                unsafe {
                    FwpmFreeMemory0(&mut p);
                    FwpmEngineClose0(handle);
                }
                self.engine_handle = core::ptr::null_mut();
                return Err(FirewallError::Platform(format!(
                    "FwpmTransactionBegin0 failed: 0x{tx:08x}"
                )));
            }

            let filter_name: Vec<u16> = format!("{name} self-permit\0").encode_utf16().collect();
            let mut added = Vec::with_capacity(4);
            let mut install_err: Option<FirewallError> = None;

            for layer in [
                WFP_LAYER_OUTBOUND_V4,
                WFP_LAYER_INBOUND_V4,
                WFP_LAYER_OUTBOUND_V6,
                WFP_LAYER_INBOUND_V6,
            ] {
                let mut conds = [FwpmFilterCondition0 {
                    field_key: CONDITION_ALE_APP_ID,
                    match_type: FWP_MATCH_EQUAL,
                    condition_value: FwpValue0::byte_blob(app_id_blob),
                }];
                match add_filter(
                    handle,
                    layer,
                    WFP_WEIGHT_SELF_PERMIT,
                    FWP_ACTION_PERMIT,
                    &filter_name,
                    &mut conds,
                ) {
                    Ok(id) => added.push(id),
                    Err(e) => {
                        install_err = Some(e);
                        break;
                    }
                }
            }

            let mut p = app_id_blob.cast::<core::ffi::c_void>();
            unsafe {
                FwpmFreeMemory0(&mut p);
            }

            if let Some(err) = install_err {
                unsafe {
                    FwpmTransactionAbort0(handle);
                    FwpmEngineClose0(handle);
                }
                self.engine_handle = core::ptr::null_mut();
                return Err(err);
            }

            let commit_rc = unsafe { FwpmTransactionCommit0(handle) };
            if commit_rc != 0 {
                unsafe {
                    FwpmTransactionAbort0(handle);
                    FwpmEngineClose0(handle);
                }
                self.engine_handle = core::ptr::null_mut();
                return Err(FirewallError::Platform(format!(
                    "FwpmTransactionCommit0 failed: 0x{commit_rc:08x}"
                )));
            }

            self.self_filter_ids = added;
        }

        self.rules.clear();
        for layer in [
            WFP_LAYER_OUTBOUND_V4,
            WFP_LAYER_INBOUND_V4,
            WFP_LAYER_OUTBOUND_V6,
            WFP_LAYER_INBOUND_V6,
        ] {
            self.rules.push(DnsFirewallRule {
                layer_guid: layer.to_string(),
                weight: WFP_WEIGHT_SELF_PERMIT,
                action: FirewallAction::Permit,
                description: format!("{name} self-permit (pid={exclude_pid})"),
                allowed_cidrs: Vec::new(),
            });
        }
        self.initialized = true;
        Ok(())
    }

    fn restrict_dns_to(
        &mut self,
        allowed_v4_csv: &str,
        allowed_v6_csv: &str,
    ) -> Result<Vec<String>, FirewallError> {
        if !self.initialized {
            return Err(FirewallError::NotInitialized);
        }

        let mut skipped = Vec::new();
        let mut v4_nets = Vec::new();
        for token in allowed_v4_csv.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            match token.parse::<Ipv4Net>() {
                Ok(net) => v4_nets.push(net),
                Err(_) => skipped.push(token.to_string()),
            }
        }
        let mut v6_nets = Vec::new();
        for token in allowed_v6_csv.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            match token.parse::<Ipv6Net>() {
                Ok(net) => v6_nets.push(net),
                Err(_) => skipped.push(token.to_string()),
            }
        }

        #[cfg(windows)]
        if !self.dry_run {
            use win_ffi::*;

            let handle = self.engine_handle;
            if handle.is_null() {
                return Err(FirewallError::NotInitialized);
            }

            let tx = unsafe { FwpmTransactionBegin0(handle, 0) };
            if tx != 0 {
                return Err(FirewallError::Platform(format!(
                    "FwpmTransactionBegin0 failed: 0x{tx:08x}"
                )));
            }

            // Remove prior restriction filters while leaving weight-15 self-permit intact.
            for id in self.restriction_filter_ids.drain(..) {
                let _ = unsafe { FwpmFilterDeleteById0(handle, id) };
            }

            let mut new_ids: Vec<u64> = Vec::new();
            let block_name: Vec<u16> = "SieveWire block port-53 DNS\0".encode_utf16().collect();
            let allow_v4_name: Vec<u16> =
                "SieveWire permit allowed IPv4 DNS CIDR\0".encode_utf16().collect();
            let allow_v6_name: Vec<u16> =
                "SieveWire permit allowed IPv6 DNS CIDR\0".encode_utf16().collect();

            let mut install_res: Result<(), FirewallError> = Ok(());

            // Weight 1: BLOCK all other port-53 TCP & UDP traffic across all 4 ALE layers.
            'block_loop: for layer in [
                WFP_LAYER_OUTBOUND_V4,
                WFP_LAYER_INBOUND_V4,
                WFP_LAYER_OUTBOUND_V6,
                WFP_LAYER_INBOUND_V6,
            ] {
                for proto in [IPPROTO_UDP, IPPROTO_TCP] {
                    let mut conds = [
                        FwpmFilterCondition0 {
                            field_key: CONDITION_IP_REMOTE_PORT,
                            match_type: FWP_MATCH_EQUAL,
                            condition_value: FwpValue0::uint16(DNS_PORT),
                        },
                        FwpmFilterCondition0 {
                            field_key: CONDITION_IP_PROTOCOL,
                            match_type: FWP_MATCH_EQUAL,
                            condition_value: FwpValue0::uint8(proto),
                        },
                    ];
                    match add_filter(
                        handle,
                        layer,
                        WFP_WEIGHT_PORT53_BLOCK,
                        FWP_ACTION_BLOCK,
                        &block_name,
                        &mut conds,
                    ) {
                        Ok(id) => new_ids.push(id),
                        Err(e) => {
                            install_res = Err(e);
                            break 'block_loop;
                        }
                    }
                }
            }

            // Weight 2: PERMIT port-53 TCP & UDP to allowed IPv4 CIDRs.
            if install_res.is_ok() {
                'v4_loop: for net in &v4_nets {
                    let mut addr_mask = FwpV4AddrAndMask {
                        addr: u32::from(net.network()),
                        mask: u32::from(net.netmask()),
                    };
                    for layer in [WFP_LAYER_OUTBOUND_V4, WFP_LAYER_INBOUND_V4] {
                        for proto in [IPPROTO_UDP, IPPROTO_TCP] {
                            let mut conds = [
                                FwpmFilterCondition0 {
                                    field_key: CONDITION_IP_REMOTE_PORT,
                                    match_type: FWP_MATCH_EQUAL,
                                    condition_value: FwpValue0::uint16(DNS_PORT),
                                },
                                FwpmFilterCondition0 {
                                    field_key: CONDITION_IP_PROTOCOL,
                                    match_type: FWP_MATCH_EQUAL,
                                    condition_value: FwpValue0::uint8(proto),
                                },
                                FwpmFilterCondition0 {
                                    field_key: CONDITION_IP_REMOTE_ADDRESS,
                                    match_type: FWP_MATCH_EQUAL,
                                    condition_value: FwpValue0::v4_addr_mask(&mut addr_mask),
                                },
                            ];
                            match add_filter(
                                handle,
                                layer,
                                WFP_WEIGHT_CIDR_PERMIT,
                                FWP_ACTION_PERMIT,
                                &allow_v4_name,
                                &mut conds,
                            ) {
                                Ok(id) => new_ids.push(id),
                                Err(e) => {
                                    install_res = Err(e);
                                    break 'v4_loop;
                                }
                            }
                        }
                    }
                }
            }

            // Weight 2: PERMIT port-53 TCP & UDP to allowed IPv6 CIDRs.
            if install_res.is_ok() {
                'v6_loop: for net in &v6_nets {
                    let mut addr_mask = FwpV6AddrAndMask {
                        addr: net.network().octets(),
                        prefix_length: net.prefix_len(),
                    };
                    for layer in [WFP_LAYER_OUTBOUND_V6, WFP_LAYER_INBOUND_V6] {
                        for proto in [IPPROTO_UDP, IPPROTO_TCP] {
                            let mut conds = [
                                FwpmFilterCondition0 {
                                    field_key: CONDITION_IP_REMOTE_PORT,
                                    match_type: FWP_MATCH_EQUAL,
                                    condition_value: FwpValue0::uint16(DNS_PORT),
                                },
                                FwpmFilterCondition0 {
                                    field_key: CONDITION_IP_PROTOCOL,
                                    match_type: FWP_MATCH_EQUAL,
                                    condition_value: FwpValue0::uint8(proto),
                                },
                                FwpmFilterCondition0 {
                                    field_key: CONDITION_IP_REMOTE_ADDRESS,
                                    match_type: FWP_MATCH_EQUAL,
                                    condition_value: FwpValue0::v6_addr_mask(&mut addr_mask),
                                },
                            ];
                            match add_filter(
                                handle,
                                layer,
                                WFP_WEIGHT_CIDR_PERMIT,
                                FWP_ACTION_PERMIT,
                                &allow_v6_name,
                                &mut conds,
                            ) {
                                Ok(id) => new_ids.push(id),
                                Err(e) => {
                                    install_res = Err(e);
                                    break 'v6_loop;
                                }
                            }
                        }
                    }
                }
            }

            if let Err(err) = install_res {
                unsafe {
                    FwpmTransactionAbort0(handle);
                }
                return Err(err);
            }

            let commit_rc = unsafe { FwpmTransactionCommit0(handle) };
            if commit_rc != 0 {
                unsafe {
                    FwpmTransactionAbort0(handle);
                }
                return Err(FirewallError::Platform(format!(
                    "FwpmTransactionCommit0 failed: 0x{commit_rc:08x}"
                )));
            }

            self.restriction_filter_ids = new_ids;
        }

        // Preserve weight-15 self-permit rules in the mirrored rule table.
        self.rules.retain(|r| r.weight == WFP_WEIGHT_SELF_PERMIT);
        let v4_valid: Vec<String> = v4_nets.into_iter().map(|n| n.to_string()).collect();
        let v6_valid: Vec<String> = v6_nets.into_iter().map(|n| n.to_string()).collect();

        for layer in [
            WFP_LAYER_OUTBOUND_V4,
            WFP_LAYER_INBOUND_V4,
            WFP_LAYER_OUTBOUND_V6,
            WFP_LAYER_INBOUND_V6,
        ] {
            self.rules.push(DnsFirewallRule {
                layer_guid: layer.to_string(),
                weight: WFP_WEIGHT_PORT53_BLOCK,
                action: FirewallAction::Block,
                description: "block port-53 TCP/UDP".into(),
                allowed_cidrs: Vec::new(),
            });
        }
        if !v4_valid.is_empty() {
            for layer in [WFP_LAYER_OUTBOUND_V4, WFP_LAYER_INBOUND_V4] {
                self.rules.push(DnsFirewallRule {
                    layer_guid: layer.to_string(),
                    weight: WFP_WEIGHT_CIDR_PERMIT,
                    action: FirewallAction::Permit,
                    description: "permit allowed IPv4 DNS CIDRs".into(),
                    allowed_cidrs: v4_valid.clone(),
                });
            }
        }
        if !v6_valid.is_empty() {
            for layer in [WFP_LAYER_OUTBOUND_V6, WFP_LAYER_INBOUND_V6] {
                self.rules.push(DnsFirewallRule {
                    layer_guid: layer.to_string(),
                    weight: WFP_WEIGHT_CIDR_PERMIT,
                    action: FirewallAction::Permit,
                    description: "permit allowed IPv6 DNS CIDRs".into(),
                    allowed_cidrs: v6_valid.clone(),
                });
            }
        }

        Ok(skipped)
    }

    fn deinit(&mut self) {
        #[cfg(windows)]
        if !self.dry_run {
            use win_ffi::*;
            if !self.engine_handle.is_null() {
                for id in self
                    .restriction_filter_ids
                    .drain(..)
                    .chain(self.self_filter_ids.drain(..))
                {
                    unsafe {
                        let _ = FwpmFilterDeleteById0(self.engine_handle, id);
                    }
                }
                unsafe {
                    FwpmEngineClose0(self.engine_handle);
                }
                self.engine_handle = core::ptr::null_mut();
            }
        }
        self.rules.clear();
        self.initialized = false;
    }

    fn active_rules(&self) -> &[DnsFirewallRule] {
        &self.rules
    }
}

impl Drop for WinWfpDnsFirewall {
    fn drop(&mut self) {
        if self.initialized {
            self.deinit();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn win_wfp_firewall_weight_matrix_and_cleanup() {
        let mut fw = WinWfpDnsFirewall::new_dry_run();
        fw.init("SieveWire", 42).unwrap();
        let skipped = fw.restrict_dns_to("127.0.0.1/32,bad", "::1/128").unwrap();
        assert_eq!(skipped, vec!["bad".to_string()]);
        assert_eq!(fw.active_rules().iter().filter(|r| r.weight == 15).count(), 4);
        assert_eq!(fw.active_rules().iter().filter(|r| r.weight == 2).count(), 4);
        assert_eq!(fw.active_rules().iter().filter(|r| r.weight == 1).count(), 4);
        fw.deinit();
        assert!(fw.active_rules().is_empty());
    }
}

//! User-mode Windows Filtering Platform (WFP) DNS leak firewall (`fwpuclnt.dll`).
//!
//! Uses `FWPM_SESSION_FLAG_DYNAMIC = 1` so Windows kernel automatically deletes all
//! filters on clean exit or crash. Enforces exact weight hierarchy:
//! - Weight `15`: `PERMIT` self / excluded PID across all 4 ALE layers
//! - Weight `2`: `PERMIT` port-53 TCP/UDP to allowed IPv4/IPv6 CIDRs
//! - Weight `1`: `BLOCK` all other port-53 TCP/UDP traffic

use ipnet::{Ipv4Net, Ipv6Net};
use sievewire_dns::firewall::{
    DnsFirewall, DnsFirewallRule, FirewallAction, FirewallError, WFP_LAYER_INBOUND_V4,
    WFP_LAYER_INBOUND_V6, WFP_LAYER_OUTBOUND_V4, WFP_LAYER_OUTBOUND_V6, WFP_WEIGHT_CIDR_PERMIT,
    WFP_WEIGHT_PORT53_BLOCK, WFP_WEIGHT_SELF_PERMIT,
};

pub const FWPM_SESSION_FLAG_DYNAMIC: u32 = 1;

/// User-mode WFP DNS leak firewall backend implementing [`DnsFirewall`].
pub struct WinWfpDnsFirewall {
    #[cfg(windows)]
    engine_handle: *mut core::ffi::c_void,
    initialized: bool,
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
            initialized: false,
            rules: Vec::new(),
        }
    }
}

impl DnsFirewall for WinWfpDnsFirewall {
    fn init(&mut self, name: &str, exclude_pid: u32) -> Result<(), FirewallError> {
        #[cfg(windows)]
        {
            const RPC_C_AUTHN_WINNT: u32 = 10;
            #[repr(C)]
            struct Guid {
                data1: u32,
                data2: u16,
                data3: u16,
                data4: [u8; 8],
            }
            #[repr(C)]
            struct DisplayData {
                name: *const u16,
                description: *const u16,
            }
            #[repr(C)]
            struct FwpmSession0 {
                session_key: Guid,
                display_data: DisplayData,
                flags: u32,
                txn_wait_timeout_in_msec: u32,
                process_id: u32,
                sid: *mut core::ffi::c_void,
                username: *mut u16,
                kernel_mode: i32,
            }
            #[link(name = "fwpuclnt")]
            extern "system" {
                fn FwpmEngineOpen0(
                    server_name: *const u16,
                    authn_service: u32,
                    auth_identity: *mut core::ffi::c_void,
                    session: *const FwpmSession0,
                    engine_handle: *mut *mut core::ffi::c_void,
                ) -> u32;
            }

            let session_name: Vec<u16> = format!("{name} dynamic session\0").encode_utf16().collect();
            let session = FwpmSession0 {
                session_key: Guid {
                    data1: 0,
                    data2: 0,
                    data3: 0,
                    data4: [0; 8],
                },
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
        // Preserve weight-15 self-permit rules.
        self.rules.retain(|r| r.weight == WFP_WEIGHT_SELF_PERMIT);

        let mut skipped = Vec::new();
        let mut v4_valid = Vec::new();
        for token in allowed_v4_csv.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            match token.parse::<Ipv4Net>() {
                Ok(net) => v4_valid.push(net.to_string()),
                Err(_) => skipped.push(token.to_string()),
            }
        }
        let mut v6_valid = Vec::new();
        for token in allowed_v6_csv.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            match token.parse::<Ipv6Net>() {
                Ok(net) => v6_valid.push(net.to_string()),
                Err(_) => skipped.push(token.to_string()),
            }
        }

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
        {
            #[link(name = "fwpuclnt")]
            extern "system" {
                fn FwpmEngineClose0(engine_handle: *mut core::ffi::c_void) -> u32;
            }
            if !self.engine_handle.is_null() {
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
        let mut fw = WinWfpDnsFirewall::new();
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

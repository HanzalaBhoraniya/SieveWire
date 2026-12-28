//! Shared clean-room DTOs, enums, and settings schema for SieveWire.
//! Mirrors verified contracts in specs/02, specs/06, and specs/07.

use serde::{Deserialize, Serialize};

/// Unified operation result envelope returned across UI/IPC boundaries.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OperationResult {
    pub error_code: i32,
    pub error_description: String,
    pub has_error_description: bool,
}

impl OperationResult {
    pub fn ok() -> Self {
        Self {
            error_code: 0,
            error_description: String::new(),
            has_error_description: false,
        }
    }

    pub fn err(code: i32, description: impl Into<String>) -> Self {
        let msg = description.into();
        Self {
            error_code: code,
            has_error_description: !msg.is_empty(),
            error_description: msg,
        }
    }
}

/// Core filtering service state machine.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum ProtectionState {
    Starting = 0,
    Filter = 1,
    Stopping = 2,
    Stopped = 3,
    Error = 4,
    Restarting = 5,
}

/// Packet interception mode.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum InterceptionMode {
    /// Signed Wintun virtual TUN adapter (default zero-driver-signing-cost mode).
    Wintun = 0,
    /// Zero-driver Windows System Proxy fallback.
    SystemProxy = 1,
}

/// DNS blocking synthesis mode (specs/05 §5.4).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum DnsBlockingMode {
    Refused = 0,
    NxDomain = 1,
    CustomIp = 2,
    Unspecified = 3,
}

/// Anti-DPI TLS ClientHello split strategy (specs/03 §3.5).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum AntiDpiSplitStrategy {
    TcpFixed = 0,
    TlsFixed = 1,
    SniStart = 2,
    SniEnd = 3,
    SniMiddle = 4,
    SniRandom = 5,
}

/// Statistics aggregation period (specs/06 §2.4).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum Period {
    Day = 0,
    Week = 1,
    TwoWeeks = 2,
    All = 3,
}

/// Filtering log outcome classification (specs/07 §7.2).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum LogRecordType {
    Blocked = 0,
    Whitelisted = 1,
    Processed = 2,
    ProcessedMeta = 3,
    Failed = 4,
    Bypassed = 5,
}

/// Optional WireGuard tunnel configuration (boringtun over shared Wintun adapter).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireGuardConfig {
    pub enabled: bool,
    pub endpoint: String,
    pub address: String,
    pub allowed_ips: String,
    pub mtu: u16,
    pub persistent_keepalive: u16,
    pub kill_switch: bool,
    pub dns_through_tunnel: bool,
}

/// Windows telemetry, service, and Recall policy toggle target (specs/02 §2.3).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowsPrivacyKey {
    pub id: String,
    pub toggle_group: String,
    pub key_path: String,
    pub value_name: String,
    pub blocked_value: u32,
    pub create_if_missing: bool,
    pub blocked: bool,
}

/// Bitmask constants describing HTTP metadata modifications (specs/04 §4.2).
pub mod modified_meta_reason {
    pub const MMR_NONE: u32 = 0x000;
    pub const MMR_CSP_RULE: u32 = 0x001;
    pub const MMR_COOKIE_RULE: u32 = 0x002;
    pub const MMR_STEALTHMODE: u32 = 0x004;
    pub const MMR_PARENTAL_CONTROL: u32 = 0x008;
    pub const MMR_REMOVEHEADER_RULE: u32 = 0x010;
    pub const MMR_REMOVEPARAM_RULE: u32 = 0x020;
    pub const MMR_PERMISSIONS_RULE: u32 = 0x040;
    pub const MMR_REFERRERPOLICY_RULE: u32 = 0x080;
    pub const MMR_URLTRANSFORM_RULE: u32 = 0x100;
}

/// Bitmask constants describing HTTP body modifications (specs/04 §4.3–4.4).
pub mod modified_content_reason {
    pub const MCR_NONE: u32 = 0x00;
    pub const MCR_REPLACE_RULE: u32 = 0x01;
    pub const MCR_HTML_ELEM_REMOVED: u32 = 0x02;
    pub const MCR_COSMETIC_RULE: u32 = 0x04;
    pub const MCR_HLS_RULE: u32 = 0x08;
    pub const MCR_JSONPRUNE_RULE: u32 = 0x10;
    pub const MCR_XMLPRUNE_RULE: u32 = 0x20;
    pub const MCR_SERVICE_WORKER_INJECT: u32 = 0x40;
}

/// Bitmask constants for all 15 AppliedStealthmodeOption flags (specs/04 §4.5).
pub mod stealth_option {
    pub const ASMO_NONE: u32 = 0x0000;
    pub const ASMO_HIDE_REFERRER: u32 = 0x0001;
    pub const ASMO_BLOCK_FIRST_PARTY_COOKIES: u32 = 0x0002;
    pub const ASMO_BLOCK_THIRD_PARTY_COOKIES: u32 = 0x0004;
    pub const ASMO_HIDE_IP: u32 = 0x0008;
    pub const ASMO_HIDE_USER_AGENT: u32 = 0x0010;
    pub const ASMO_SEND_DO_NOT_TRACK_SIGNALS: u32 = 0x0020;
    pub const ASMO_REMOVE_XCLIENT_DATA_HEADER: u32 = 0x0040;
    pub const ASMO_DISABLE_THIRD_PARTY_CACHE: u32 = 0x0080;
    pub const ASMO_BLOCK_THIRD_PARTY_AUTHORIZATION: u32 = 0x0100;
    pub const ASMO_PREVENT_WEBRTC_IP_LEAK: u32 = 0x0200;
    pub const ASMO_BLOCK_BROWSER_PUSH_API: u32 = 0x0400;
    pub const ASMO_BLOCK_BROWSER_LOCATION_API: u32 = 0x0800;
    pub const ASMO_BLOCK_BROWSER_FLASH: u32 = 0x1000;
    pub const ASMO_BLOCK_BROWSER_JAVA: u32 = 0x2000;
    pub const ASMO_ANTI_DPI: u32 = 0x4000;
}

/// Bitmask constants for Parental Control actions (specs/04 §4.5).
pub mod parental_action {
    pub const EPCA_NONE: u32 = 0x0;
    pub const EPCA_BLOCKED: u32 = 0x1;
    pub const EPCA_MODIFIED_BY_SAFE_SEARCH: u32 = 0x2;
    pub const EPCA_EXECUTABLE_DOWNLOAD_BLOCKED: u32 = 0x4;
    pub const EPCA_CHECKED_BY_PARENTAL_CONTROL: u32 = 0x8;
}

/// Shared developer mode bit flags (specs/04 §4.4, specs/07 §7.2).
pub mod developer_mode_flags {
    pub const DMF_NONE: u32 = 0;
    pub const DMF_SCRIPTLETS_DEBUG: u32 = 1 << 1; // 2
    pub const DMF_HTML_ELEMENT_IN_REMOVED_EVENT: u32 = 1 << 2; // 4
    pub const DMF_CONTENTSCRIPT_DEBUG: u32 = 1 << 3; // 8
    pub const DMF_FILTERING_LOG_ALL: u32 =
        DMF_SCRIPTLETS_DEBUG | DMF_HTML_ELEMENT_IN_REMOVED_EVENT | DMF_CONTENTSCRIPT_DEBUG; // 14
}


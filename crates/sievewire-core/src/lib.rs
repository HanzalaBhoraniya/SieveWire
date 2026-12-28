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

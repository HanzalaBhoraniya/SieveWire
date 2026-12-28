//! Typed JSON-RPC / Named Pipe IPC contracts and push event definitions.
//! Replaces legacy WCF Named Pipes (specs/02 §2.2).

use serde::{Deserialize, Serialize};
use sievewire_core::ProtectionState;

/// Connected IPC client identity metadata (mirrors specs/02 §2.2).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientIdentity {
    pub id: String,
    pub sid: String,
    pub app_data_folder_path: String,
    pub local_app_data_folder_path: String,
    pub type_name: String,
    pub process_id: u32,
}

/// Envelope for typed RPC requests between UI / Extension Host and `sievewire-svc`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IpcRequest {
    pub id: u64,
    pub service: String,
    pub method: String,
    pub params: serde_json::Value,
}

/// Envelope for typed RPC responses.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IpcResponse {
    pub id: u64,
    pub ok: bool,
    pub result: serde_json::Value,
    pub error_code: i32,
    pub error_description: Option<String>,
}

/// Clean-room in-scope push events emitted by `sievewire-svc` (specs/02 §2.2).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload")]
pub enum ServiceEvent {
    ProtectionStateChanged { state: ProtectionState },
    ForcedFilteringStart,
    ForcedFilteringStop { ignore_clients: bool },
    DnsSettingsChanged,
    AdvancedSettingsChanged,
    AdvancedSettingsError,
    AnnoyancesSettingsChanged,
    ApplicationsChanged,
    FiltersChanged,
    FilterRuleChanged,
    GeneralSettingsChanged,
    NetworkSettingsChanged,
    ProtectionSettingsChanged,
    StatisticsSettingsChanged,
    TrackingProtectionPresetChanged,
    UserscriptsChanged,
    UserscriptsSettingsChanged,
    WindowsPrivacyChanged,
    WireGuardStateChanged { enabled: bool },
    HttpsFilteringStatusChanged { domain: String, is_enabled: bool },
    UnsafeRequestBlocked { request_url: String, safebrowsing_hit: bool },
    DriverFailed,
    DnsProxyInitializationFailed,
    WrongProxyPort { port: u16 },
    SettingsResetToDefault,
    ServiceStopped,
}

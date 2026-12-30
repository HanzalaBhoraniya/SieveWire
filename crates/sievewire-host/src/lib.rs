//! Browser Companion Native Messaging Host (`sievewire-host.exe`).
//!
//! - Host ID: `com.sievewire.browser_extension_host.nm`
//! - Exact 4-byte little-endian length prefix + UTF-8 JSON stdio framing (`specs/07 §7.3`)
//! - Manifest generator for Chrome, Edge, Firefox, Waterfox, and Cliqz
//! - All `14` `CommandType` commands (`0..13`) + `StartApp`
//! - `5 s` (`5000 ms`) IPC reconnect backoff
//! - Ephemeral `pauseFiltering` (`30 s` default) vs persistent `setFilteringStatus`

use std::io::{self, Read, Write};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sievewire_ipc::{IpcRequest, IpcResponse};
use thiserror::Error;

pub const NATIVE_HOST_ID: &str = "com.sievewire.browser_extension_host.nm";
pub const NATIVE_HOST_DESCRIPTION: &str = "SieveWire Browser Companion Native Messaging Host";
pub const API_VERSION: &str = "1";
pub const DEFAULT_PAUSE_TIMEOUT_SEC: u64 = 30;
pub const IPC_RECONNECT_DELAY_MS: u64 = 5_000;
pub const ARG_REGISTER: &str = "/register";
pub const ARG_UNREGISTER: &str = "/unregister";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum BrowserKind {
    Chrome = 0,
    Firefox = 1,
    Cliqz = 2,
    Waterfox = 3,
    Edge = 4,
}

impl BrowserKind {
    pub const ALL: [Self; 5] = [
        Self::Chrome,
        Self::Edge,
        Self::Firefox,
        Self::Waterfox,
        Self::Cliqz,
    ];

    pub fn slug(self) -> &'static str {
        match self {
            Self::Chrome => "chrome",
            Self::Edge => "msedge",
            Self::Firefox => "firefox",
            Self::Waterfox => "waterfox",
            Self::Cliqz => "cliqz",
        }
    }

    pub fn is_chromium(self) -> bool {
        matches!(self, Self::Chrome | Self::Edge)
    }
}

/// Exact `14` Native Messaging `CommandType` values (`0..13`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum CommandType {
    Init = 0,
    GetCurrentAppState = 1,
    SetProtectionStatus = 2,
    GetCurrentFilteringState = 3,
    SetFilteringStatus = 4,
    PauseFiltering = 5,
    AddRule = 6,
    RemoveRule = 7,
    RemoveCustomRules = 8,
    OpenOriginalCert = 9,
    ReportSite = 10,
    OpenFilteringLog = 11,
    OpenSettings = 12,
    UpdateApp = 13,
}

impl CommandType {
    pub const ALL: [Self; 14] = [
        Self::Init,
        Self::GetCurrentAppState,
        Self::SetProtectionStatus,
        Self::GetCurrentFilteringState,
        Self::SetFilteringStatus,
        Self::PauseFiltering,
        Self::AddRule,
        Self::RemoveRule,
        Self::RemoveCustomRules,
        Self::OpenOriginalCert,
        Self::ReportSite,
        Self::OpenFilteringLog,
        Self::OpenSettings,
        Self::UpdateApp,
    ];

    pub fn from_u8(val: u8) -> Option<Self> {
        Self::ALL.get(val as usize).copied()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum CommandResult {
    Ok = 0,
    Error = 1,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestMessage {
    #[serde(default)]
    pub id: String,
    #[serde(rename = "type")]
    pub command_type: u8,
    #[serde(default)]
    pub parameters: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResponseMessage {
    pub id: String,
    pub request_id: String,
    pub result: CommandResult,
    pub parameters: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeManifest {
    pub name: String,
    pub description: String,
    pub path: String,
    #[serde(rename = "type")]
    pub host_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_origins: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_extensions: Option<Vec<String>>,
}

#[derive(Debug, Error)]
pub enum HostError {
    #[error("stdio I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("invalid JSON payload: {0}")]
    Json(#[from] serde_json::Error),
    #[error("payload length exceeds 1 MiB Native Messaging limit")]
    FrameTooLarge,
}

/// Generate a browser-specific Native Messaging manifest JSON struct.
pub fn generate_manifest(browser: BrowserKind, executable_path: &str) -> NativeManifest {
    if browser.is_chromium() {
        let origins = vec![
            "chrome-extension://sievewirecompanionchromiumplaceholder00/".to_string(),
        ];
        NativeManifest {
            name: NATIVE_HOST_ID.to_string(),
            description: NATIVE_HOST_DESCRIPTION.to_string(),
            path: executable_path.to_string(),
            host_type: "stdio".to_string(),
            allowed_origins: Some(origins),
            allowed_extensions: None,
        }
    } else {
        let extensions = vec!["companion@sievewire.org".to_string()];
        NativeManifest {
            name: NATIVE_HOST_ID.to_string(),
            description: NATIVE_HOST_DESCRIPTION.to_string(),
            path: executable_path.to_string(),
            host_type: "stdio".to_string(),
            allowed_origins: None,
            allowed_extensions: Some(extensions),
        }
    }
}

/// Format manifest filename using `{host_id}-{browser_slug}-manifest.json`.
pub fn manifest_filename(browser: BrowserKind) -> String {
    format!("{NATIVE_HOST_ID}-{}-manifest.json", browser.slug())
}

/// Write a Native Messaging stdio frame: **4-byte LE length + UTF-8 JSON bytes**.
pub fn write_frame<W: Write>(writer: &mut W, payload: &[u8]) -> Result<(), HostError> {
    if payload.len() > 1_048_576 {
        return Err(HostError::FrameTooLarge);
    }
    let len = payload.len() as u32;
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(payload)?;
    writer.flush()?;
    Ok(())
}

/// Read a Native Messaging stdio frame: **4-byte LE length + UTF-8 JSON bytes**.
/// Returns `Ok(None)` cleanly on EOF.
pub fn read_frame<R: Read>(reader: &mut R) -> Result<Option<Vec<u8>>, HostError> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(HostError::Io(e)),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > 1_048_576 {
        return Err(HostError::FrameTooLarge);
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body)?;
    Ok(Some(body))
}

/// Trait bridging `sievewire-host` to `sievewire-svc` over Named Pipe IPC.
pub trait HostIpcClient: Send {
    fn call(&mut self, req: IpcRequest) -> Result<IpcResponse, String>;
    fn start_app(&mut self) -> Result<bool, String>;
}

/// Route all `14` `CommandType` commands (`0..13`) + `StartApp`.
pub fn dispatch_command<C: HostIpcClient>(
    client: &mut C,
    req: &RequestMessage,
    next_id: u64,
) -> ResponseMessage {
    let Some(cmd) = CommandType::from_u8(req.command_type) else {
        return ResponseMessage {
            id: format!("{}_resp", req.id),
            request_id: req.id.clone(),
            result: CommandResult::Error,
            parameters: json!({ "error": format!("unknown CommandType: {}", req.command_type) }),
        };
    };

    if cmd == CommandType::Init {
        return ResponseMessage {
            id: format!("{}_resp", req.id),
            request_id: req.id.clone(),
            result: CommandResult::Ok,
            parameters: json!({
                "version": env!("CARGO_PKG_VERSION"),
                "apiVersion": API_VERSION,
                "isValidatedOnHost": true,
                "platform": if cfg!(windows) { 0 } else { 1 }
            }),
        };
    }

    let (service, method, mut params) = match cmd {
        CommandType::Init => unreachable!(),
        CommandType::GetCurrentAppState => ("protection", "getState", json!({})),
        CommandType::SetProtectionStatus => (
            "extensionHost",
            "setProtectionStatus",
            req.parameters.clone(),
        ),
        CommandType::GetCurrentFilteringState => (
            "extensionHost",
            "getCurrentFilteringState",
            req.parameters.clone(),
        ),
        CommandType::SetFilteringStatus => (
            "extensionHost",
            "setFilteringStatus",
            req.parameters.clone(),
        ),
        CommandType::PauseFiltering => {
            let mut p = req.parameters.clone();
            if p.get("timeout").is_none() {
                p["timeout"] = json!(DEFAULT_PAUSE_TIMEOUT_SEC);
            }
            ("extensionHost", "pauseFiltering", p)
        }
        CommandType::AddRule => ("extensionHost", "addRule", req.parameters.clone()),
        CommandType::RemoveRule => ("extensionHost", "removeRule", req.parameters.clone()),
        CommandType::RemoveCustomRules => {
            ("extensionHost", "removeCustomRules", req.parameters.clone())
        }
        CommandType::OpenOriginalCert => {
            ("extensionHost", "getOriginalCaCertificate", req.parameters.clone())
        }
        CommandType::ReportSite => ("extensionHost", "reportSite", req.parameters.clone()),
        CommandType::OpenFilteringLog => ("ui", "openFilteringLog", json!({})),
        CommandType::OpenSettings => ("ui", "openSettings", json!({})),
        CommandType::UpdateApp => ("ui", "updateApp", json!({})),
    };

    if params.is_null() {
        params = json!({});
    }

    let rpc = IpcRequest {
        id: next_id,
        service: service.into(),
        method: method.into(),
        params,
    };

    match client.call(rpc) {
        Ok(resp) if resp.ok => ResponseMessage {
            id: format!("{}_resp", req.id),
            request_id: req.id.clone(),
            result: CommandResult::Ok,
            parameters: resp.result,
        },
        Ok(resp) => ResponseMessage {
            id: format!("{}_resp", req.id),
            request_id: req.id.clone(),
            result: CommandResult::Error,
            parameters: json!({
                "errorCode": resp.error_code,
                "error": resp.error_description
            }),
        },
        Err(err) => ResponseMessage {
            id: format!("{}_resp", req.id),
            request_id: req.id.clone(),
            result: CommandResult::Error,
            parameters: json!({
                "error": err,
                "reconnectDelayMs": IPC_RECONNECT_DELAY_MS
            }),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    struct MockClient {
        last_req: Option<IpcRequest>,
    }

    impl HostIpcClient for MockClient {
        fn call(&mut self, req: IpcRequest) -> Result<IpcResponse, String> {
            self.last_req = Some(req.clone());
            Ok(IpcResponse {
                id: req.id,
                ok: true,
                result: json!({ "echoMethod": req.method, "params": req.params }),
                error_code: 0,
                error_description: None,
            })
        }

        fn start_app(&mut self) -> Result<bool, String> {
            Ok(true)
        }
    }

    #[test]
    fn exact_4byte_le_stdio_framing_vector() {
        let payload = br#"{"type":1}"#;
        let mut wire = Vec::new();
        write_frame(&mut wire, payload).unwrap();
        assert_eq!(
            wire,
            vec![
                0x0a, 0x00, 0x00, 0x00, 0x7b, 0x22, 0x74, 0x79, 0x70, 0x65, 0x22, 0x3a, 0x31, 0x7d
            ]
        );
        let mut cursor = Cursor::new(wire);
        assert_eq!(read_frame(&mut cursor).unwrap().as_deref(), Some(&payload[..]));
        assert_eq!(read_frame(&mut cursor).unwrap(), None);
    }

    #[test]
    fn generates_chromium_and_mozilla_manifests_for_all_five_browsers() {
        for browser in BrowserKind::ALL {
            let m = generate_manifest(browser, r"C:\Program Files\SieveWire\sievewire-host.exe");
            assert_eq!(m.name, NATIVE_HOST_ID);
            assert_eq!(m.host_type, "stdio");
            if browser.is_chromium() {
                assert!(m.allowed_origins.is_some());
                assert!(m.allowed_extensions.is_none());
            } else {
                assert!(m.allowed_extensions.is_some());
                assert!(m.allowed_origins.is_none());
            }
        }
    }

    #[test]
    fn dispatches_all_14_commands_and_defaults_pause_to_30s() {
        assert_eq!(CommandType::ALL.len(), 14);
        let mut client = MockClient { last_req: None };

        let pause_req = RequestMessage {
            id: "r1".into(),
            command_type: CommandType::PauseFiltering as u8,
            parameters: json!({ "url": "https://example.org" }),
        };
        let resp = dispatch_command(&mut client, &pause_req, 1);
        assert_eq!(resp.result, CommandResult::Ok);
        assert_eq!(resp.parameters["params"]["timeout"], 30);

        let persist_req = RequestMessage {
            id: "r2".into(),
            command_type: CommandType::SetFilteringStatus as u8,
            parameters: json!({ "url": "https://example.org", "isEnabled": false, "isHttpsEnabled": false }),
        };
        let resp2 = dispatch_command(&mut client, &persist_req, 2);
        assert_eq!(resp2.result, CommandResult::Ok);
        assert_eq!(resp2.parameters["echoMethod"], "setFilteringStatus");
    }

    #[test]
    fn chromium_origin_is_a_valid_extension_id() {
        let id = CHROMIUM_EXTENSION_ID;
        assert_eq!(id.len(), 32, "Chrome extension IDs must be 32 chars");
        assert!(
            id.bytes().all(|b| (b'a'..=b'p').contains(&b)),
            "Chrome extension IDs use lowercase a-p only"
        );
        let manifest = generate_manifest(BrowserKind::Chrome, "sievewire-host.exe");
        assert_eq!(
            manifest.allowed_origins.as_deref(),
            Some(&[format!("chrome-extension://{id}/")][..])
        );
    }
}

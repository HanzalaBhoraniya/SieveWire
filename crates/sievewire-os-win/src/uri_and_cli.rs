//! Custom URI scheme registration (`sievewire:`, `sdns://`), `sievewire-ctl` CLI
//! flag grammar, and GitHub Releases updater contract (`UpdateState 0..7`).

use serde::{Deserialize, Serialize};

pub const URI_SCHEME_APP: &str = "sievewire";
pub const URI_SCHEME_SDNS: &str = "sdns";
pub const GITHUB_RELEASES_API: &str =
    "https://api.github.com/repos/HanzalaBhoraniya/SieveWire/releases/latest";

/// Clean-room CLI flags for `sievewire-ctl.exe` (`specs/02 §2.4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CtlCommand {
    ServiceRun,
    ServiceStop,
    CleanupCerts,
    RegisterHost,
    UnregisterHost,
    Uninstall,
}

impl CtlCommand {
    pub fn parse_flag(flag: &str) -> Option<Self> {
        match flag {
            "--service-run" => Some(Self::ServiceRun),
            "--service-stop" => Some(Self::ServiceStop),
            "--cleanup-certs" => Some(Self::CleanupCerts),
            "--register-host" => Some(Self::RegisterHost),
            "--unregister-host" => Some(Self::UnregisterHost),
            "--uninstall" => Some(Self::Uninstall),
            _ => None,
        }
    }

    pub fn as_flag(self) -> &'static str {
        match self {
            Self::ServiceRun => "--service-run",
            Self::ServiceStop => "--service-stop",
            Self::CleanupCerts => "--cleanup-certs",
            Self::RegisterHost => "--register-host",
            Self::UnregisterHost => "--unregister-host",
            Self::Uninstall => "--uninstall",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum UpdateState {
    Idle = 0,
    Checking = 1,
    Available = 2,
    Downloading = 3,
    ReadyToUpdate = 4,
    Updating = 5,
    InstallerRun = 6,
    Error = 7,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UriAction {
    pub scheme: String,
    pub action: String,
    pub raw_uri: String,
}

pub fn parse_custom_uri(uri: &str) -> Option<UriAction> {
    if let Some(rest) = uri.strip_prefix("sdns://") {
        return Some(UriAction {
            scheme: URI_SCHEME_SDNS.into(),
            action: rest.to_string(),
            raw_uri: uri.to_string(),
        });
    }
    if let Some(rest) = uri.strip_prefix("sievewire:") {
        let action = rest.trim_start_matches('/').split('?').next().unwrap_or("");
        return Some(UriAction {
            scheme: URI_SCHEME_APP.into(),
            action: action.to_string(),
            raw_uri: uri.to_string(),
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ctl_flags_and_custom_uris() {
        assert_eq!(CtlCommand::parse_flag("--service-run"), Some(CtlCommand::ServiceRun));
        assert_eq!(CtlCommand::parse_flag("--uninstall"), Some(CtlCommand::Uninstall));
        assert_eq!(CtlCommand::parse_flag("--register-host"), Some(CtlCommand::RegisterHost));
        assert_eq!(CtlCommand::parse_flag("--unknown"), None);

        let sdns = parse_custom_uri("sdns://AQM").unwrap();
        assert_eq!(sdns.scheme, "sdns");
        let app = parse_custom_uri("sievewire://subscribe?url=https://example.org").unwrap();
        assert_eq!(app.scheme, "sievewire");
        assert_eq!(app.action, "subscribe");
    }
}

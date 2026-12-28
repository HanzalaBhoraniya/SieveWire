//! Windows OS integration adapters behind cross-platform Rust traits.
//!
//! Provides `#[cfg(windows)]` native implementations (`wintun.dll`, `fwpuclnt.dll`,
//! `CertOpenStore`, `iphlpapi`, HKLM privacy snapshot/restore, native SCM API) and
//! clean no-op/mock stubs on non-Windows hosts so the entire workspace compiles everywhere.

pub mod capture;
pub mod cert_store;
pub mod privacy_policy;
pub mod process;
pub mod uri_and_cli;
pub mod wfp_firewall;

pub use capture::{
    evaluate_exclusion_precedence, CaptureAction, CaptureError, PacketCapture, PacketFlowMeta,
    SystemProxyAdapter, WintunCapture, DEFAULT_EXCLUDED_CIDRS,
};
pub use cert_store::{
    build_nss_certutil_install_args, build_nss_certutil_remove_args, WinCertStore,
    FIREFOX_ENTERPRISE_POLICY_JSON,
};
pub use privacy_policy::{
    apply_privacy_group, HklmPrivacyTarget, PrivacyPolicyError, PrivacyToggleGroup,
    RegistryPolicyBackend, RegistrySnapshotStore, AUTOLOGGER_REG_PATH, PRIVACY_TARGETS,
    SNAPSHOT_DDL,
};
pub use process::{normalize_store_app_path, ProcessLookup, SocketOwner, WinProcessLookup};
pub use uri_and_cli::{
    parse_custom_uri, CtlCommand, UpdateState, UriAction, GITHUB_RELEASES_API, URI_SCHEME_APP,
    URI_SCHEME_SDNS,
};
pub use wfp_firewall::{WinWfpDnsFirewall, FWPM_SESSION_FLAG_DYNAMIC};

//! SieveWire optional WireGuard tunnel client (`boringtun`-ready trait layer),
//! `.conf` parser with secret redaction, split tunneling, and kill-switch policy.

pub mod config;
pub mod engine;
pub mod split;

pub use config::{InterfaceConfig, PeerConfig, RedactedKey, TunnelConfigError, WireGuardConfig};
#[cfg(feature = "wireguard")]
pub use engine::BoringTunAdapter;
pub use engine::{EgressPath, MockTunnelAdapter, TunnelAdapter, TunnelError, TunnelStats};
pub use split::{
    is_lan_or_loopback, KillSwitchPolicy, RouteDecision, SplitMode, SplitTunnelPolicy,
};

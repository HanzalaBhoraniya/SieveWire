//! Split-tunneling matcher (per-app & CIDR inclusion/exclusion) and kill-switch policy.

use std::net::IpAddr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum SplitMode {
    /// Route all traffic through tunnel except excluded apps/CIDRs.
    Exclude = 0,
    /// Route only included apps/CIDRs through tunnel.
    Include = 1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum KillSwitchPolicy {
    Disabled = 0,
    AllowLanOnly = 1,
    StrictBlockNonTunnel = 2,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitTunnelPolicy {
    pub mode: SplitMode,
    pub apps: Vec<String>,
    pub cidrs: Vec<IpNet>,
    pub dns_through_tunnel: bool,
    pub kill_switch: KillSwitchPolicy,
}

impl Default for SplitTunnelPolicy {
    fn default() -> Self {
        Self {
            mode: SplitMode::Exclude,
            apps: Vec::new(),
            cidrs: Vec::new(),
            dns_through_tunnel: true,
            kill_switch: KillSwitchPolicy::AllowLanOnly,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteDecision {
    Tunnel,
    Bypass,
    KillSwitchBlock,
}

impl SplitTunnelPolicy {
    /// Decide whether traffic from `app_name` to `dst_ip` enters the WireGuard tunnel,
    /// bypasses directly, or is blocked by the kill switch when disconnected.
    pub fn decide(&self, app_name: &str, dst_ip: IpAddr, tunnel_connected: bool) -> RouteDecision {
        let app_hit = self.apps.iter().any(|a| a.eq_ignore_ascii_case(app_name));
        let cidr_hit = self.cidrs.iter().any(|net| net.contains(&dst_ip));
        let matched = app_hit || cidr_hit;

        let wants_tunnel = match self.mode {
            SplitMode::Exclude => !matched,
            SplitMode::Include => matched,
        };

        if !wants_tunnel {
            return RouteDecision::Bypass;
        }
        if tunnel_connected {
            return RouteDecision::Tunnel;
        }

        match self.kill_switch {
            KillSwitchPolicy::Disabled => RouteDecision::Bypass,
            KillSwitchPolicy::AllowLanOnly => {
                if is_lan_or_loopback(dst_ip) {
                    RouteDecision::Bypass
                } else {
                    RouteDecision::KillSwitchBlock
                }
            }
            KillSwitchPolicy::StrictBlockNonTunnel => RouteDecision::KillSwitchBlock,
        }
    }
}

pub fn is_lan_or_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_tunnel_cidr_and_app_matching() {
        let policy = SplitTunnelPolicy {
            mode: SplitMode::Exclude,
            apps: vec!["game.exe".into()],
            cidrs: vec!["198.51.100.0/24".parse().unwrap()],
            dns_through_tunnel: true,
            kill_switch: KillSwitchPolicy::AllowLanOnly,
        };

        assert_eq!(
            policy.decide("browser.exe", "192.0.2.5".parse().unwrap(), true),
            RouteDecision::Tunnel
        );
        assert_eq!(
            policy.decide("game.exe", "192.0.2.5".parse().unwrap(), true),
            RouteDecision::Bypass
        );
        assert_eq!(
            policy.decide("browser.exe", "198.51.100.42".parse().unwrap(), true),
            RouteDecision::Bypass
        );
    }

    #[test]
    fn kill_switch_policies_when_disconnected() {
        let lan_ip: IpAddr = "192.168.1.10".parse().unwrap();
        let pub_ip: IpAddr = "192.0.2.10".parse().unwrap();

        let allow_lan = SplitTunnelPolicy {
            kill_switch: KillSwitchPolicy::AllowLanOnly,
            ..SplitTunnelPolicy::default()
        };
        assert_eq!(
            allow_lan.decide("app.exe", lan_ip, false),
            RouteDecision::Bypass
        );
        assert_eq!(
            allow_lan.decide("app.exe", pub_ip, false),
            RouteDecision::KillSwitchBlock
        );

        let strict = SplitTunnelPolicy {
            kill_switch: KillSwitchPolicy::StrictBlockNonTunnel,
            ..SplitTunnelPolicy::default()
        };
        assert_eq!(
            strict.decide("app.exe", lan_ip, false),
            RouteDecision::KillSwitchBlock
        );
    }
}

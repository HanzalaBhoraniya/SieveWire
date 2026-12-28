//! Clean `DnsFirewall` trait enforcing WFP DNS leak-protection weight hierarchy:
//! - Weight `15` (highest): `PERMIT` self / excluded PID across all 4 ALE layers
//! - Weight `2` (middle): `PERMIT` port-53 TCP/UDP to allowed IPv4/IPv6 CIDRs
//! - Weight `1` (lowest): `BLOCK` all other port-53 TCP/UDP traffic

use ipnet::{Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const WFP_WEIGHT_SELF_PERMIT: u8 = 15;
pub const WFP_WEIGHT_CIDR_PERMIT: u8 = 2;
pub const WFP_WEIGHT_PORT53_BLOCK: u8 = 1;

pub const WFP_LAYER_INBOUND_V4: &str = "{E1CD9FE7-F4B5-4273-96C0-592E487B8650}";
pub const WFP_LAYER_INBOUND_V6: &str = "{A3B42C97-9F04-4672-B87E-CEE9C483257F}";
pub const WFP_LAYER_OUTBOUND_V4: &str = "{C38D57D1-05A7-4C33-904F-7FBCEEE60E82}";
pub const WFP_LAYER_OUTBOUND_V6: &str = "{4A72393B-319F-44BC-84C3-BA54DCB3B6B4}";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FirewallAction {
    Permit,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsFirewallRule {
    pub layer_guid: String,
    pub weight: u8,
    pub action: FirewallAction,
    pub description: String,
    pub allowed_cidrs: Vec<String>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum FirewallError {
    #[error("firewall engine is not initialized")]
    NotInitialized,
    #[error("platform firewall operation failed: {0}")]
    Platform(String),
}

/// Platform-agnostic DNS leak firewall trait.
/// Phase 6 implements the Windows `fwpuclnt.dll` dynamic-session backend.
pub trait DnsFirewall: Send {
    fn init(&mut self, name: &str, exclude_pid: u32) -> Result<(), FirewallError>;
    fn restrict_dns_to(
        &mut self,
        allowed_v4_csv: &str,
        allowed_v6_csv: &str,
    ) -> Result<Vec<String>, FirewallError>;
    fn deinit(&mut self);
    fn active_rules(&self) -> &[DnsFirewallRule];
}

/// Deterministic mock/no-op implementation for cloud, Linux/macOS, and unit tests.
#[derive(Debug, Default)]
pub struct MockDnsFirewall {
    initialized: bool,
    rules: Vec<DnsFirewallRule>,
}

impl DnsFirewall for MockDnsFirewall {
    fn init(&mut self, name: &str, exclude_pid: u32) -> Result<(), FirewallError> {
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
        // Keep weight-15 self-permit rules intact.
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
                    description: "allow port-53 IPv4 CIDRs".into(),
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
                    description: "allow port-53 IPv6 CIDRs".into(),
                    allowed_cidrs: v6_valid.clone(),
                });
            }
        }

        Ok(skipped)
    }

    fn deinit(&mut self) {
        self.rules.clear();
        self.initialized = false;
    }

    fn active_rules(&self) -> &[DnsFirewallRule] {
        &self.rules
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mock_firewall_builds_exact_weight_hierarchy_and_skips_bad_cidrs() {
        let mut fw = MockDnsFirewall::default();
        fw.init("SieveWire", 0).unwrap();
        let skipped = fw
            .restrict_dns_to("not-an-ip,127.0.0.1/32", "::1/128")
            .unwrap();
        assert_eq!(skipped, vec!["not-an-ip".to_string()]);
        let rules = fw.active_rules();
        assert_eq!(rules.iter().filter(|r| r.weight == 15).count(), 4);
        assert_eq!(rules.iter().filter(|r| r.weight == 2).count(), 4);
        assert_eq!(rules.iter().filter(|r| r.weight == 1).count(), 4);
        fw.deinit();
        assert!(fw.active_rules().is_empty());
    }
}

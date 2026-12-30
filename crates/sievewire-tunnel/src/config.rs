//! WireGuard `.conf` parser and validator with secret redaction in `Debug`/`Display`.

use std::fmt;
use std::net::{IpAddr, SocketAddr};

use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Redacted wrapper preventing cryptographic keys from leaking into logs or `Debug` output.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedKey(String);

impl RedactedKey {
    pub fn from_base64_32(input: &str) -> Result<Self, TunnelConfigError> {
        let trimmed = input.trim();
        let decoded = BASE64_STD
            .decode(trimmed.as_bytes())
            .map_err(|_| TunnelConfigError::InvalidKeyLength)?;
        if decoded.len() != 32 {
            return Err(TunnelConfigError::InvalidKeyLength);
        }
        Ok(Self(trimmed.to_string()))
    }

    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for RedactedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for RedactedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceConfig {
    pub private_key: RedactedKey,
    pub addresses: Vec<IpNet>,
    pub dns: Vec<IpAddr>,
    pub mtu: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerConfig {
    pub public_key: String,
    pub preshared_key: Option<RedactedKey>,
    pub endpoint: Option<SocketAddr>,
    pub allowed_ips: Vec<IpNet>,
    pub persistent_keepalive: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireGuardConfig {
    pub interface: InterfaceConfig,
    pub peers: Vec<PeerConfig>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TunnelConfigError {
    #[error("missing [Interface] section")]
    MissingInterface,
    #[error("missing PrivateKey in [Interface]")]
    MissingPrivateKey,
    #[error("missing PublicKey in [Peer]")]
    MissingPublicKey,
    #[error("key must be base64-encoded 32 bytes")]
    InvalidKeyLength,
    #[error("invalid CIDR '{0}'")]
    InvalidCidr(String),
    #[error("invalid IP address '{0}'")]
    InvalidIp(String),
    #[error("invalid endpoint '{0}'")]
    InvalidEndpoint(String),
    #[error("invalid MTU value '{0}' (expected 576..=9000)")]
    InvalidMtu(String),
    #[error("invalid PersistentKeepalive '{0}'")]
    InvalidKeepalive(String),
    #[error("unknown section '[{0}]'")]
    UnknownSection(String),
    #[error("malformed line: '{0}'")]
    MalformedLine(String),
    #[error("at least one [Peer] section is required")]
    NoPeers,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    None,
    Interface,
    Peer,
}

#[derive(Default)]
struct PeerBuilder {
    public_key: Option<String>,
    preshared_key: Option<RedactedKey>,
    endpoint: Option<SocketAddr>,
    allowed_ips: Vec<IpNet>,
    persistent_keepalive: Option<u16>,
}

impl PeerBuilder {
    fn build(self) -> Result<PeerConfig, TunnelConfigError> {
        let public_key = self
            .public_key
            .ok_or(TunnelConfigError::MissingPublicKey)?;
        Ok(PeerConfig {
            public_key,
            preshared_key: self.preshared_key,
            endpoint: self.endpoint,
            allowed_ips: self.allowed_ips,
            persistent_keepalive: self.persistent_keepalive,
        })
    }
}

impl WireGuardConfig {
    /// Parse and validate a standard WireGuard `.conf` string.
    pub fn parse(input: &str) -> Result<Self, TunnelConfigError> {
        let mut section = Section::None;
        let mut seen_interface = false;
        let mut private_key: Option<RedactedKey> = None;
        let mut addresses = Vec::new();
        let mut dns = Vec::new();
        let mut mtu: Option<u16> = None;
        let mut peers = Vec::new();
        let mut current_peer: Option<PeerBuilder> = None;

        for raw_line in input.lines() {
            let line = raw_line
                .split(['#', ';'])
                .next()
                .unwrap_or("")
                .trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                if let Some(pb) = current_peer.take() {
                    peers.push(pb.build()?);
                }
                let name = &line[1..line.len() - 1];
                match name {
                    "Interface" => {
                        section = Section::Interface;
                        seen_interface = true;
                    }
                    "Peer" => {
                        section = Section::Peer;
                        current_peer = Some(PeerBuilder::default());
                    }
                    other => return Err(TunnelConfigError::UnknownSection(other.to_string())),
                }
                continue;
            }

            let Some((key, val)) = line.split_once('=') else {
                return Err(TunnelConfigError::MalformedLine(line.to_string()));
            };
            let key = key.trim();
            let val = val.trim();

            match section {
                Section::Interface => match key {
                    "PrivateKey" => {
                        private_key = Some(RedactedKey::from_base64_32(val)?);
                    }
                    "Address" => {
                        for item in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                            let net = item
                                .parse::<IpNet>()
                                .map_err(|_| TunnelConfigError::InvalidCidr(item.to_string()))?;
                            addresses.push(net);
                        }
                    }
                    "DNS" => {
                        for item in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                            let ip = item
                                .parse::<IpAddr>()
                                .map_err(|_| TunnelConfigError::InvalidIp(item.to_string()))?;
                            dns.push(ip);
                        }
                    }
                    "MTU" => {
                        let parsed = val
                            .parse::<u16>()
                            .ok()
                            .filter(|&m| (576..=9000).contains(&m))
                            .ok_or_else(|| TunnelConfigError::InvalidMtu(val.to_string()))?;
                        mtu = Some(parsed);
                    }
                    _ => {}
                },
                Section::Peer => {
                    let pb = current_peer
                        .as_mut()
                        .ok_or(TunnelConfigError::MissingPublicKey)?;
                    match key {
                        "PublicKey" => {
                            let validated = RedactedKey::from_base64_32(val)?;
                            pb.public_key = Some(validated.expose_secret().to_string());
                        }
                        "PresharedKey" => {
                            pb.preshared_key = Some(RedactedKey::from_base64_32(val)?);
                        }
                        "Endpoint" => {
                            let ep = val
                                .parse::<SocketAddr>()
                                .map_err(|_| TunnelConfigError::InvalidEndpoint(val.to_string()))?;
                            pb.endpoint = Some(ep);
                        }
                        "AllowedIPs" => {
                            for item in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                                let net = item.parse::<IpNet>().map_err(|_| {
                                    TunnelConfigError::InvalidCidr(item.to_string())
                                })?;
                                pb.allowed_ips.push(net);
                            }
                        }
                        "PersistentKeepalive" => {
                            let ka = val.parse::<u16>().map_err(|_| {
                                TunnelConfigError::InvalidKeepalive(val.to_string())
                            })?;
                            pb.persistent_keepalive = Some(ka);
                        }
                        _ => {}
                    }
                }
                Section::None => return Err(TunnelConfigError::MalformedLine(line.to_string())),
            }
        }

        if let Some(pb) = current_peer.take() {
            peers.push(pb.build()?);
        }

        if !seen_interface {
            return Err(TunnelConfigError::MissingInterface);
        }
        let private_key = private_key.ok_or(TunnelConfigError::MissingPrivateKey)?;
        if peers.is_empty() {
            return Err(TunnelConfigError::NoPeers);
        }

        Ok(Self {
            interface: InterfaceConfig {
                private_key,
                addresses,
                dns,
                mtu,
            },
            peers,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key(byte: u8) -> String {
        BASE64_STD.encode([byte; 32])
    }

    #[test]
    fn parses_valid_conf_and_redacts_secrets() {
        let priv_k = test_key(0x11);
        let pub_k = test_key(0x22);
        let psk = test_key(0x33);
        let conf = format!(
            "[Interface]\n\
             PrivateKey = {priv_k}\n\
             Address = 10.7.0.2/32, fd07::2/128\n\
             DNS = 1.1.1.1, 2606:4700:4700::1111\n\
             MTU = 1420\n\
             \n\
             [Peer]\n\
             PublicKey = {pub_k}\n\
             PresharedKey = {psk}\n\
             Endpoint = 198.51.100.7:51820\n\
             AllowedIPs = 0.0.0.0/0, ::/0\n\
             PersistentKeepalive = 25\n"
        );

        let parsed = WireGuardConfig::parse(&conf).unwrap();
        assert_eq!(parsed.interface.addresses.len(), 2);
        assert_eq!(parsed.interface.mtu, Some(1420));
        assert_eq!(parsed.peers.len(), 1);
        assert_eq!(parsed.peers[0].persistent_keepalive, Some(25));

        let dbg = format!("{parsed:?}");
        assert!(!dbg.contains(&priv_k));
        assert!(!dbg.contains(&psk));
        assert!(dbg.contains("[REDACTED]"));

        // S4: JSON serialization must redact private_key and preshared_key.
        let json = serde_json::to_string(&parsed).unwrap();
        assert!(!json.contains(&priv_k));
        assert!(!json.contains(&psk));
        assert!(json.contains("[REDACTED]"));

        // Deserializing the redacted JSON back must be rejected rather than silently accepted.
        assert!(serde_json::from_str::<WireGuardConfig>(&json).is_err());
    }

    #[test]
    fn rejects_malformed_conf() {
        assert_eq!(
            WireGuardConfig::parse("[Peer]\nPublicKey = invalid"),
            Err(TunnelConfigError::InvalidKeyLength)
        );
        assert_eq!(
            WireGuardConfig::parse(&format!("[Interface]\nPrivateKey = {}", test_key(1))),
            Err(TunnelConfigError::NoPeers)
        );
    }
}

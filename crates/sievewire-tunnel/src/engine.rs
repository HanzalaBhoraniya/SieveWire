//! Tunnel adapter trait designed to share a single `Wintun` packet channel:
//! `App -> Wintun -> AdBlock/DNS -> [Anti-DPI OR WireGuard] -> Internet`.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::WireGuardConfig;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EgressPath {
    AntiDpi,
    WireGuard,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TunnelStats {
    pub connected: bool,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub handshake_count: u64,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TunnelError {
    #[error("tunnel is not connected")]
    NotConnected,
    #[error("tunnel is already connected")]
    AlreadyConnected,
    #[error("empty packet")]
    EmptyPacket,
    #[error("tunnel backend error: {0}")]
    Backend(String),
}

/// Clean WireGuard tunnel adapter trait (backed by `boringtun` on Windows when enabled).
pub trait TunnelAdapter: Send {
    fn connect(&mut self, cfg: &WireGuardConfig) -> Result<(), TunnelError>;
    fn disconnect(&mut self);
    fn stats(&self) -> TunnelStats;
    fn encapsulate(&mut self, ip_packet: &[u8]) -> Result<Vec<u8>, TunnelError>;
    fn decapsulate(&mut self, wg_datagram: &[u8]) -> Result<Vec<u8>, TunnelError>;
}

/// Mock tunnel adapter for cloud preview, Linux/macOS builds, and unit tests.
#[derive(Debug, Default)]
pub struct MockTunnelAdapter {
    stats: TunnelStats,
}

impl MockTunnelAdapter {
    const MOCK_HEADER: [u8; 4] = [0x04, 0x00, 0x00, 0x00]; // WireGuard transport data type byte
}

impl TunnelAdapter for MockTunnelAdapter {
    fn connect(&mut self, _cfg: &WireGuardConfig) -> Result<(), TunnelError> {
        if self.stats.connected {
            return Err(TunnelError::AlreadyConnected);
        }
        self.stats.connected = true;
        self.stats.handshake_count += 1;
        Ok(())
    }

    fn disconnect(&mut self) {
        self.stats.connected = false;
    }

    fn stats(&self) -> TunnelStats {
        self.stats
    }

    fn encapsulate(&mut self, ip_packet: &[u8]) -> Result<Vec<u8>, TunnelError> {
        if !self.stats.connected {
            return Err(TunnelError::NotConnected);
        }
        if ip_packet.is_empty() {
            return Err(TunnelError::EmptyPacket);
        }
        let mut out = Vec::with_capacity(Self::MOCK_HEADER.len() + ip_packet.len());
        out.extend_from_slice(&Self::MOCK_HEADER);
        out.extend_from_slice(ip_packet);
        self.stats.tx_bytes += out.len() as u64;
        self.stats.tx_packets += 1;
        Ok(out)
    }

    fn decapsulate(&mut self, wg_datagram: &[u8]) -> Result<Vec<u8>, TunnelError> {
        if !self.stats.connected {
            return Err(TunnelError::NotConnected);
        }
        if wg_datagram.len() <= Self::MOCK_HEADER.len()
            || !wg_datagram.starts_with(&Self::MOCK_HEADER)
        {
            return Err(TunnelError::Backend("invalid mock WireGuard header".into()));
        }
        let payload = wg_datagram[Self::MOCK_HEADER.len()..].to_vec();
        self.stats.rx_bytes += wg_datagram.len() as u64;
        self.stats.rx_packets += 1;
        Ok(payload)
    }
}

/// Real userspace WireGuard tunnel adapter backed by Cloudflare's `boringtun` crate.
#[cfg(feature = "wireguard")]
pub struct BoringTunAdapter {
    tunn: Option<boringtun::noise::Tunn>,
    stats: TunnelStats,
    scratch: Vec<u8>,
}

#[cfg(feature = "wireguard")]
impl Default for BoringTunAdapter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "wireguard")]
impl BoringTunAdapter {
    const MAX_PACKET_SIZE: usize = 65_535;

    pub fn new() -> Self {
        Self {
            tunn: None,
            stats: TunnelStats::default(),
            scratch: vec![0u8; Self::MAX_PACKET_SIZE],
        }
    }

    fn decode_key32(b64: &str) -> Result<[u8; 32], TunnelError> {
        use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
        let bytes = BASE64_STD
            .decode(b64.trim().as_bytes())
            .map_err(|_| TunnelError::Backend("invalid base64 WireGuard key".into()))?;
        bytes
            .try_into()
            .map_err(|_| TunnelError::Backend("WireGuard key must be 32 bytes".into()))
    }
}

#[cfg(feature = "wireguard")]
impl TunnelAdapter for BoringTunAdapter {
    fn connect(&mut self, cfg: &WireGuardConfig) -> Result<(), TunnelError> {
        if self.tunn.is_some() {
            return Err(TunnelError::AlreadyConnected);
        }
        let peer = cfg
            .peers
            .first()
            .ok_or_else(|| TunnelError::Backend("at least one [Peer] is required".into()))?;

        let priv_bytes = Self::decode_key32(cfg.interface.private_key.expose_secret())?;
        let peer_pub_bytes = Self::decode_key32(&peer.public_key)?;
        let psk = match &peer.preshared_key {
            Some(k) => Some(Self::decode_key32(k.expose_secret())?),
            None => None,
        };

        let secret = boringtun::x25519::StaticSecret::from(priv_bytes);
        let peer_pub = boringtun::x25519::PublicKey::from(peer_pub_bytes);

        let tunn = boringtun::noise::Tunn::new(
            secret,
            peer_pub,
            psk,
            peer.persistent_keepalive,
            1,
            None,
        );

        self.tunn = Some(tunn);
        self.stats.connected = true;
        self.stats.handshake_count += 1;
        Ok(())
    }

    fn disconnect(&mut self) {
        self.tunn = None;
        self.stats.connected = false;
    }

    fn stats(&self) -> TunnelStats {
        self.stats
    }

    fn encapsulate(&mut self, ip_packet: &[u8]) -> Result<Vec<u8>, TunnelError> {
        if ip_packet.is_empty() {
            return Err(TunnelError::EmptyPacket);
        }
        let tunn = self.tunn.as_mut().ok_or(TunnelError::NotConnected)?;
        match tunn.encapsulate(ip_packet, &mut self.scratch) {
            boringtun::noise::TunnResult::WriteToNetwork(bytes) => {
                self.stats.tx_bytes += bytes.len() as u64;
                self.stats.tx_packets += 1;
                Ok(bytes.to_vec())
            }
            boringtun::noise::TunnResult::Done => Ok(Vec::new()),
            boringtun::noise::TunnResult::Err(err) => {
                Err(TunnelError::Backend(format!("boringtun encapsulate error: {err:?}")))
            }
            other => Err(TunnelError::Backend(format!(
                "unexpected boringtun encapsulate result: {other:?}"
            ))),
        }
    }

    fn decapsulate(&mut self, wg_datagram: &[u8]) -> Result<Vec<u8>, TunnelError> {
        if wg_datagram.is_empty() {
            return Err(TunnelError::EmptyPacket);
        }
        let tunn = self.tunn.as_mut().ok_or(TunnelError::NotConnected)?;
        match tunn.decapsulate(None, wg_datagram, &mut self.scratch) {
            boringtun::noise::TunnResult::WriteToTunnelV4(bytes, _)
            | boringtun::noise::TunnResult::WriteToTunnelV6(bytes, _) => {
                self.stats.rx_bytes += wg_datagram.len() as u64;
                self.stats.rx_packets += 1;
                Ok(bytes.to_vec())
            }
            boringtun::noise::TunnResult::WriteToNetwork(bytes) => {
                self.stats.tx_bytes += bytes.len() as u64;
                Ok(bytes.to_vec())
            }
            boringtun::noise::TunnResult::Done => Ok(Vec::new()),
            boringtun::noise::TunnResult::Err(err) => {
                Err(TunnelError::Backend(format!("boringtun decapsulate error: {err:?}")))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};

    fn sample_config() -> WireGuardConfig {
        let priv_k = BASE64_STD.encode([0x10; 32]);
        let pub_k = BASE64_STD.encode([0x20; 32]);
        WireGuardConfig::parse(&format!(
            "[Interface]\nPrivateKey = {priv_k}\nAddress = 10.7.0.2/32\n\
             [Peer]\nPublicKey = {pub_k}\nAllowedIPs = 0.0.0.0/0\n"
        ))
        .unwrap()
    }

    #[test]
    fn mock_adapter_encapsulates_and_tracks_stats() {
        let mut adapter = MockTunnelAdapter::default();
        assert_eq!(adapter.encapsulate(b"pkt"), Err(TunnelError::NotConnected));

        adapter.connect(&sample_config()).unwrap();
        let framed = adapter.encapsulate(b"hello-ip").unwrap();
        let raw = adapter.decapsulate(&framed).unwrap();
        assert_eq!(raw, b"hello-ip");
        assert_eq!(adapter.stats().tx_packets, 1);
        assert_eq!(adapter.stats().rx_packets, 1);

        adapter.disconnect();
        assert!(!adapter.stats().connected);
    }
}

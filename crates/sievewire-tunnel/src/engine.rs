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

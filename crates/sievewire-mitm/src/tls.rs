//! `rustls` + `aws-lc-rs` TLS configuration helper with post-quantum key-share
//! preference (`X25519MLKEM768` / `0x11ec`), ALPN clamping to `{h2, http/1.1}`,
//! TLS 1.3 toggle, ECH `TYPE 65` config fetcher/cache, and `TlsInfoEvent` DTO.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, SupportedProtocolVersion};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Post-quantum hybrid TLS named group IDs.
pub const GROUP_X25519_MLKEM768: u16 = 0x11ec;
pub const GROUP_X25519_KYBER768_DRAFT00: u16 = 0x6399;

/// Classical fallback TLS named group IDs (X25519, P-256, P-384, P-521).
pub const CLASSICAL_GROUPS: [u16; 4] = [0x001d, 0x0017, 0x0018, 0x0019];

/// TLS handshake state machine values (`0..8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum SfsState {
    None = 0,
    CompleteDecodeOnlyClientHandshake = 1,
    LookupEchConfigList = 2,
    ClientHandshake = 3,
    ClientHandshakeCompleteCertVerification = 4,
    ClientHandshakeCertVerified = 5,
    ClientHandshakeCertGenerated = 6,
    ServerHandshake = 7,
    DataExchange = 8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsInfoEvent {
    pub session_id: u64,
    pub cert_der: Vec<u8>,
    pub tls_version: i32,
    pub cipher: String,
    pub ech: bool,
    pub quic: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsConfigOptions {
    pub use_tls13: bool,
    pub ech_enabled: bool,
    pub prefer_pq_key_share: bool,
}

impl Default for TlsConfigOptions {
    fn default() -> Self {
        Self {
            use_tls13: true,
            ech_enabled: true,
            prefer_pq_key_share: true,
        }
    }
}

#[derive(Debug, Error)]
pub enum TlsConfigError {
    #[error("rustls configuration error: {0}")]
    Rustls(#[from] rustls::Error),
}

/// Mirror post-quantum key shares from the ClientHello with `X25519MLKEM768` (`0x11ec`)
/// preferred first, followed by classical fallback groups.
pub fn mirror_pq_groups(client_groups: &[u16], prefer_pq: bool) -> Vec<u16> {
    let mut out = Vec::with_capacity(CLASSICAL_GROUPS.len() + 2);
    if prefer_pq {
        if client_groups.contains(&GROUP_X25519_MLKEM768) {
            out.push(GROUP_X25519_MLKEM768);
        }
        if client_groups.contains(&GROUP_X25519_KYBER768_DRAFT00) {
            out.push(GROUP_X25519_KYBER768_DRAFT00);
        }
    }
    for g in CLASSICAL_GROUPS {
        out.push(g);
    }
    out
}

/// Clamp ALPN protocol offers strictly to `{ "h2", "http/1.1" }`.
pub fn clamp_alpn(offered: &[&[u8]]) -> Vec<Vec<u8>> {
    offered
        .iter()
        .copied()
        .filter(|p| *p == b"h2" || *p == b"http/1.1")
        .map(|p| p.to_vec())
        .collect()
}

/// Adapt TLS 1.2 `h2` cipher selection by leaf key type.
pub fn tls12_h2_cipher_suite(is_ecdsa: bool) -> &'static str {
    if is_ecdsa {
        "ECDHE+aECDSA+AESGCM"
    } else {
        "ECDHE+aRSA+AESGCM"
    }
}

/// Build a `rustls::ServerConfig` using `aws-lc-rs`, respecting `use_tls13` and clamped ALPN.
pub fn build_downstream_server_config(
    cert_der: Vec<u8>,
    pkcs8_key_der: Vec<u8>,
    offered_alpn: &[&[u8]],
    opts: &TlsConfigOptions,
) -> Result<ServerConfig, TlsConfigError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let versions: &[&'static SupportedProtocolVersion] = if opts.use_tls13 {
        &[&rustls::version::TLS13, &rustls::version::TLS12]
    } else {
        &[&rustls::version::TLS12]
    };

    let cert_chain = vec![CertificateDer::from(cert_der)];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_key_der));

    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)?
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)?;

    cfg.alpn_protocols = clamp_alpn(offered_alpn);
    Ok(cfg)
}

/// Trait for fetching ECHConfigList via DNS `HTTPS (TYPE 65)` records.
pub trait EchConfigFetcher: Send + Sync {
    fn fetch_ech_config(&self, host: &str) -> Option<(Vec<u8>, u64)>;
}

#[derive(Debug, Clone)]
struct EchCacheEntry {
    config_list: Vec<u8>,
    expires_at_sec: u64,
}

/// LRU + TTL cache for ECH `TYPE 65` configs and verified-only retry configs.
pub struct EchConfigCache {
    capacity: usize,
    inner: Mutex<(HashMap<String, EchCacheEntry>, VecDeque<String>)>,
}

impl EchConfigCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            inner: Mutex::new((HashMap::new(), VecDeque::new())),
        }
    }

    pub fn get(&self, host: &str, now_sec: u64) -> Option<Vec<u8>> {
        let key = host.to_ascii_lowercase();
        let mut guard = self.inner.lock().ok()?;
        let entry = guard.0.get(&key)?.clone();
        if now_sec >= entry.expires_at_sec {
            guard.0.remove(&key);
            if let Some(pos) = guard.1.iter().position(|k| k == &key) {
                guard.1.remove(pos);
            }
            return None;
        }
        if let Some(pos) = guard.1.iter().position(|k| k == &key) {
            guard.1.remove(pos);
        }
        guard.1.push_front(key);
        Some(entry.config_list)
    }

    pub fn put(&self, host: &str, config_list: Vec<u8>, ttl_sec: u64, now_sec: u64) {
        if self.capacity == 0 || ttl_sec == 0 {
            return;
        }
        let key = host.to_ascii_lowercase();
        if let Ok(mut guard) = self.inner.lock() {
            if !guard.0.contains_key(&key) {
                while guard.0.len() >= self.capacity {
                    if let Some(old) = guard.1.pop_back() {
                        guard.0.remove(&old);
                    } else {
                        break;
                    }
                }
            }
            guard.0.insert(
                key.clone(),
                EchCacheEntry {
                    config_list,
                    expires_at_sec: now_sec.saturating_add(ttl_sec),
                },
            );
            if let Some(pos) = guard.1.iter().position(|k| k == &key) {
                guard.1.remove(pos);
            }
            guard.1.push_front(key);
        }
    }

    /// Cache an ECH retry config ONLY if the fallback public-name certificate was verified.
    pub fn cache_retry_if_verified(
        &self,
        host: &str,
        fallback_cert_verified: bool,
        retry_config: Vec<u8>,
        ttl_sec: u64,
        now_sec: u64,
    ) -> bool {
        if !fallback_cert_verified || retry_config.is_empty() {
            return false;
        }
        self.put(host, retry_config, ttl_sec, now_sec);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mirrors_x25519_mlkem768_first() {
        let offered = [GROUP_X25519_KYBER768_DRAFT00, GROUP_X25519_MLKEM768, 0x001d];
        let mirrored = mirror_pq_groups(&offered, true);
        assert_eq!(mirrored[0], GROUP_X25519_MLKEM768);
        assert_eq!(mirrored[1], GROUP_X25519_KYBER768_DRAFT00);
        assert_eq!(mirrored[2], 0x001d);
    }

    #[test]
    fn clamps_alpn_to_h2_and_http11() {
        let clamped = clamp_alpn(&[b"h3", b"h2", b"spdy/3", b"http/1.1"]);
        assert_eq!(clamped, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    }

    #[test]
    fn ech_cache_enforces_ttl_and_verified_retry_only() {
        let cache = EchConfigCache::new(4);
        assert!(!cache.cache_retry_if_verified("cf.example", false, vec![1, 2, 3], 60, 100));
        assert!(cache.get("cf.example", 100).is_none());

        assert!(cache.cache_retry_if_verified("cf.example", true, vec![4, 5, 6], 60, 100));
        assert_eq!(cache.get("CF.EXAMPLE", 159), Some(vec![4, 5, 6]));
        assert!(cache.get("cf.example", 160).is_none());
    }
}

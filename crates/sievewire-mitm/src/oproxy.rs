//! Clean 15-state outbound proxy client (`Direct`, `HTTP CONNECT`, `HTTPS CONNECT`,
//! `SOCKS4`, `SOCKS5` + UDP relay, `H2 CONNECT`), 1-second coalesced reachability tester,
//! and dual-stack `FakeDNS` reverse lookup map.
//!
//! Strictly clean-room: standard RFC protocols only (no proprietary proxy extensions).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Coalescing window for duplicate IP reachability probes (`999,999,999` ns).
pub const REACHABILITY_COALESCE_NS: u64 = 999_999_999;

/// Maximum allowed HTTP/2 CONNECT header size (`8 KiB`).
pub const H2_CONNECT_MAX_HEADER_BYTES: usize = 0x2000;

/// Standard clean-room SOCKS4 userid string.
const SOCKS4_USERID: &[u8] = b"sievewire\0";

/// All 15 outbound proxy state-machine values (`0..14`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum OproxyState {
    Initialized = 0,
    Connecting = 1,
    ConnectingAiaRequested = 2,
    ConnectingAiaReceived = 3,
    Connected = 4,
    HttpConnReqSent = 5,
    Socks4ConnReqSent = 6,
    Socks5AuthMethReqSent = 7,
    Socks5AuthMethAcked = 8,
    Socks5AuthReqSent = 9,
    Socks5Authed = 10,
    Socks5ConnReqSent = 11,
    Failed = 12,
    Negotiated = 13,
    Finished = 14,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum OutboundProxyMode {
    Direct = 0,
    HttpConnect = 1,
    HttpsConnect = 2,
    Socks4 = 3,
    Socks5 = 4,
    HttpsH2Connect = 5,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ReachabilityResult {
    Reachable = 0,
    Unreachable = 1,
    Refused = 2,
    TimedOut = 3,
    Unknown = 4,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum OproxyError {
    #[error("SOCKS4 only supports IPv4 destinations")]
    Socks4Ipv6Unsupported,
    #[error("SOCKS5 username exceeds 255 bytes")]
    Socks5UserTooLong,
    #[error("SOCKS5 password exceeds 255 bytes")]
    Socks5PasswordTooLong,
    #[error("SOCKS5 UDP relay hostname address type (0x03) rejected")]
    Socks5UdpHostnameRejected,
    #[error("HTTP/2 CONNECT header exceeds 8192 bytes")]
    H2HeaderTooLarge,
    #[error("invalid CONNECT host authority: '{0}'")]
    InvalidHost(String),
}

fn validate_authority(host: &str) -> Result<(), OproxyError> {
    if host.is_empty()
        || host.len() > 255
        || host
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'/' || b == b'\\' || b == b'@')
    {
        return Err(OproxyError::InvalidHost(host.to_string()));
    }
    Ok(())
}

/// Build an HTTP/1.1 `CONNECT host:port` request with optional Basic auth.
pub fn build_http_connect_request(
    host: &str,
    port: u16,
    auth: Option<(&str, &str)>,
) -> Result<Vec<u8>, OproxyError> {
    validate_authority(host)?;
    let mut req = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n");
    if let Some((user, pass)) = auth {
        if user.bytes().any(|b| b == b'\r' || b == b'\n')
            || pass.bytes().any(|b| b == b'\r' || b == b'\n')
        {
            return Err(OproxyError::InvalidHost("CRLF in proxy credentials".into()));
        }
        let token = BASE64_STD.encode(format!("{user}:{pass}"));
        req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    req.push_str("\r\n");
    if req.len() > H2_CONNECT_MAX_HEADER_BYTES {
        return Err(OproxyError::H2HeaderTooLarge);
    }
    Ok(req.into_bytes())
}

/// Build a standard RFC-compliant SOCKS4 CONNECT frame (IPv4 only, `"sievewire\0"` userid).
pub fn build_socks4_connect_request(dst: SocketAddr) -> Result<Vec<u8>, OproxyError> {
    let SocketAddr::V4(v4) = dst else {
        return Err(OproxyError::Socks4Ipv6Unsupported);
    };
    let mut out = Vec::with_capacity(8 + SOCKS4_USERID.len());
    out.push(0x04); // VN
    out.push(0x01); // CD = CONNECT
    out.extend_from_slice(&v4.port().to_be_bytes());
    out.extend_from_slice(&v4.ip().octets());
    out.extend_from_slice(SOCKS4_USERID);
    Ok(out)
}

pub fn parse_socks4_response(reply: &[u8]) -> bool {
    reply.len() >= 8 && reply[1] == 0x5a
}

/// Build a standard RFC 1929 SOCKS5 username/password auth packet (`<= 255` B each).
pub fn build_socks5_auth_request(user: &str, pass: &str) -> Result<Vec<u8>, OproxyError> {
    if user.len() > 255 {
        return Err(OproxyError::Socks5UserTooLong);
    }
    if pass.len() > 255 {
        return Err(OproxyError::Socks5PasswordTooLong);
    }
    let mut out = Vec::with_capacity(3 + user.len() + pass.len());
    out.push(0x01); // subnegotiation version
    out.push(user.len() as u8);
    out.extend_from_slice(user.as_bytes());
    out.push(pass.len() as u8);
    out.extend_from_slice(pass.as_bytes());
    Ok(out)
}

/// Build a standard RFC 1928 SOCKS5 `CONNECT (0x01)` or `UDP ASSOCIATE (0x03)` request.
pub fn build_socks5_request(cmd: u8, dst: SocketAddr) -> Vec<u8> {
    let mut out = vec![0x05, cmd, 0x00];
    match dst {
        SocketAddr::V4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            out.push(0x04);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    out
}

/// Validate SOCKS5 UDP relay reply address type (rejects hostname `atyp = 0x03`).
pub fn validate_socks5_udp_atyp(atyp: u8) -> Result<(), OproxyError> {
    if atyp == 0x03 {
        return Err(OproxyError::Socks5UdpHostnameRejected);
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct ProbeEntry {
    started_at_ns: u64,
    result: ReachabilityResult,
}

/// 1-second coalesced TCP reachability cache preventing duplicate SYN probes.
#[derive(Debug, Default)]
pub struct ReachabilityCoalescer {
    entries: Mutex<HashMap<SocketAddr, ProbeEntry>>,
}

impl ReachabilityCoalescer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Check `addr` at monotonic timestamp `now_ns`.
    /// Calls `probe_fn` at most once per `999,999,999` ns window for the same `SocketAddr`.
    pub fn check_or_probe<F>(
        &self,
        addr: SocketAddr,
        now_ns: u64,
        probe_fn: F,
    ) -> ReachabilityResult
    where
        F: FnOnce(SocketAddr) -> ReachabilityResult,
    {
        if let Ok(guard) = self.entries.lock() {
            if let Some(entry) = guard.get(&addr) {
                if now_ns.saturating_sub(entry.started_at_ns) <= REACHABILITY_COALESCE_NS {
                    return entry.result;
                }
            }
        }
        let result = probe_fn(addr);
        if let Ok(mut guard) = self.entries.lock() {
            guard.insert(
                addr,
                ProbeEntry {
                    started_at_ns: now_ns,
                    result,
                },
            );
        }
        result
    }

    pub fn flush(&self) {
        if let Ok(mut guard) = self.entries.lock() {
            guard.clear();
        }
    }
}

/// Dual-stack FakeDNS reverse lookup map mapping synthetic IPv4/IPv6 loopback/benchmark
/// addresses back to original queried domain names.
#[derive(Debug, Default, Clone)]
pub struct FakeDnsMap {
    inner: Arc<Mutex<FakeDnsInner>>,
}

#[derive(Debug, Default)]
struct FakeDnsInner {
    ip_to_domain: HashMap<IpAddr, String>,
    domain_to_ips: HashMap<String, (Option<Ipv4Addr>, Option<Ipv6Addr>)>,
    next_v4: u32,
    next_v6: u128,
}

impl FakeDnsMap {
    pub fn new() -> Self {
        Self::default()
    }

    /// Allocate or retrieve a synthetic IPv4 (RFC 2544 `198.18.0.0/15`) for `domain`.
    pub fn assign_v4(&self, domain: &str) -> Ipv4Addr {
        let key = domain.trim_end_matches('.').to_ascii_lowercase();
        let mut guard = self.inner.lock().expect("fakedns lock");
        if let Some((Some(ip), _)) = guard.domain_to_ips.get(&key) {
            return *ip;
        }
        guard.next_v4 = guard.next_v4.wrapping_add(1).max(1);
        let offset = guard.next_v4 & 0x0001_ffff;
        let ip = Ipv4Addr::from(0xc612_0000u32 | offset);
        guard.ip_to_domain.insert(IpAddr::V4(ip), key.clone());
        guard.domain_to_ips.entry(key).or_default().0 = Some(ip);
        ip
    }

    /// Allocate or retrieve a synthetic IPv6 (ULA `fd00::/8`) for `domain`.
    pub fn assign_v6(&self, domain: &str) -> Ipv6Addr {
        let key = domain.trim_end_matches('.').to_ascii_lowercase();
        let mut guard = self.inner.lock().expect("fakedns lock");
        if let Some((_, Some(ip))) = guard.domain_to_ips.get(&key) {
            return *ip;
        }
        guard.next_v6 = guard.next_v6.wrapping_add(1).max(1);
        let ip = Ipv6Addr::from(0xfd00_0000_0000_0000_0000_0000_0000_0000u128 | guard.next_v6);
        guard.ip_to_domain.insert(IpAddr::V6(ip), key.clone());
        guard.domain_to_ips.entry(key).or_default().1 = Some(ip);
        ip
    }

    /// Reverse-lookup a synthetic IP back to its domain name.
    pub fn reverse_lookup(&self, ip: IpAddr) -> Option<String> {
        self.inner.lock().ok()?.ip_to_domain.get(&ip).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn socks4_and_socks5_validation_clean_room() {
        let v4: SocketAddr = "192.0.2.10:443".parse().unwrap();
        let pkt = build_socks4_connect_request(v4).unwrap();
        assert_eq!(&pkt[..2], &[0x04, 0x01]);
        assert!(pkt.ends_with(b"sievewire\0"));

        let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        assert_eq!(
            build_socks4_connect_request(v6),
            Err(OproxyError::Socks4Ipv6Unsupported)
        );
        assert_eq!(
            validate_socks5_udp_atyp(0x03),
            Err(OproxyError::Socks5UdpHostnameRejected)
        );
        assert!(build_socks5_auth_request(&"a".repeat(256), "pw").is_err());
    }

    #[test]
    fn reachability_coalesces_duplicate_probes_within_1s() {
        let coalescer = ReachabilityCoalescer::new();
        let addr: SocketAddr = "192.0.2.99:443".parse().unwrap();
        let probes = AtomicUsize::new(0);

        let r1 = coalescer.check_or_probe(addr, 1_000_000, |_| {
            probes.fetch_add(1, Ordering::SeqCst);
            ReachabilityResult::Reachable
        });
        let r2 = coalescer.check_or_probe(addr, 501_000_000, |_| {
            probes.fetch_add(1, Ordering::SeqCst);
            ReachabilityResult::Unreachable
        });

        assert_eq!(r1, ReachabilityResult::Reachable);
        assert_eq!(r2, ReachabilityResult::Reachable);
        assert_eq!(probes.load(Ordering::SeqCst), 1);

        // After > 1s window, probes again.
        let r3 = coalescer.check_or_probe(addr, 1_100_000_000, |_| {
            probes.fetch_add(1, Ordering::SeqCst);
            ReachabilityResult::TimedOut
        });
        assert_eq!(r3, ReachabilityResult::TimedOut);
        assert_eq!(probes.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn fakedns_dual_stack_reverse_lookup() {
        let map = FakeDnsMap::new();
        let ip4 = map.assign_v4("Example.ORG.");
        let ip6 = map.assign_v6("Example.ORG.");
        assert_eq!(map.reverse_lookup(IpAddr::V4(ip4)).as_deref(), Some("example.org"));
        assert_eq!(map.reverse_lookup(IpAddr::V6(ip6)).as_deref(), Some("example.org"));
        assert_eq!(map.assign_v4("example.org"), ip4);
    }

    #[test]
    fn connect_rejects_crlf_and_invalid_authority() {
        assert!(matches!(
            build_http_connect_request("example.org\r\nX-Evil: 1", 443, None),
            Err(OproxyError::InvalidHost(_))
        ));
        assert!(matches!(
            build_http_connect_request("user@example.org", 443, None),
            Err(OproxyError::InvalidHost(_))
        ));
        assert!(matches!(
            build_http_connect_request("", 443, None),
            Err(OproxyError::InvalidHost(_))
        ));
        assert!(matches!(
            build_http_connect_request("example.org", 443, Some(("u\r\n", "p"))),
            Err(OproxyError::InvalidHost(_))
        ));
        assert!(build_http_connect_request("example.org", 443, Some(("u", "p"))).is_ok());
    }
}

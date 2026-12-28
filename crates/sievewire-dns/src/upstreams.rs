//! Upstream DNS transports, bootstrapping, fallback domain pattern validation,
//! parallel upstream racing, and synthetic negative SOA records.

use std::net::IpAddr;
use std::sync::Arc;
use std::thread;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::cache::{DnsPacket, DnsRdata, DnsRecord, SoaData, RR_TYPE_SOA};
use crate::stamp::StampProto;

/// Verified DoQ QUIC ALPN token (`"doq"`, length 3).
pub const DOQ_ALPN: &[u8] = b"doq";

/// Verified DoH/HTTP3 wire ALPN token (`\x02h3`).
pub const DOH_H3_WIRE_ALPN: &[u8] = b"\x02h3";

/// Clean-room negative SOA MNAME (replaces vendor domain).
pub const NEGATIVE_SOA_MNAME: &str = "fake-for-negative-caching.sievewire.local.";
pub const NEGATIVE_SOA_REFRESH_SEC: u32 = 1800;
pub const NEGATIVE_SOA_EXPIRE_SEC: u32 = 604_800;
pub const NEGATIVE_SOA_MIN_TTL_SEC: u32 = 86_400;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum CryptoConstruction {
    Undefined = 0,
    XSalsa20Poly1305 = 1,
    XChaCha20Poly1305 = 2,
}

impl CryptoConstruction {
    pub fn from_u8(val: u8) -> Result<Self, UpstreamError> {
        match val {
            1 => Ok(Self::XSalsa20Poly1305),
            2 => Ok(Self::XChaCha20Poly1305),
            other => Err(UpstreamError::UnsupportedCrypto(other)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum DnsFallbackMode {
    None = 0,
    System = 1,
    Custom = 2,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamOptions {
    pub id: i32,
    pub address: String,
    pub bootstrap: Vec<String>,
    pub resolved_ip: Option<IpAddr>,
    pub outbound_interface_index: u32,
    pub fingerprints: Vec<String>,
    pub timeout_ms: u32,
}

#[derive(Debug, Error, PartialEq, Eq, Clone)]
pub enum UpstreamError {
    #[error("bootstrap failure: {0}")]
    BootstrapFailed(String),
    #[error("bootstrapped to empty address list")]
    BootstrapEmpty,
    #[error("upstream timeout after {0} ms")]
    Timeout(u32),
    #[error("transport error: {0}")]
    Transport(String),
    #[error("unsupported DNSCrypt crypto construction: {0}")]
    UnsupportedCrypto(u8),
    #[error("all upstreams failed")]
    AllFailed,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum FallbackPatternError {
    #[error("fallback domain pattern must not be empty")]
    Empty,
    #[error("invalid character '{0}' in fallback domain pattern")]
    InvalidChar(char),
    #[error("Wildcard at the end of pattern '{0}'")]
    TrailingWildcard(String),
}

/// Unified upstream transport trait implemented by Plain, DoH, DoT, DoQ, and DNSCrypt.
pub trait UpstreamTransport: Send + Sync {
    fn id(&self) -> i32;
    fn address(&self) -> &str;
    fn protocol(&self) -> StampProto;
    fn alpn(&self) -> Option<&'static [u8]>;
    fn exchange(&self, req: &DnsPacket) -> Result<DnsPacket, UpstreamError>;
}

/// Bootstrap resolver trait (must never recurse into itself).
pub trait BootstrapResolver: Send + Sync {
    fn resolve(&self, host: &str, bootstrap_ips: &[String]) -> Result<Vec<IpAddr>, UpstreamError>;
}

/// Descriptor for Plain UDP/TCP upstream transport.
#[derive(Debug, Clone)]
pub struct PlainUpstream {
    pub options: UpstreamOptions,
}

/// Descriptor for DoH (HTTP/3 `\x02h3`, H2, H1.1) upstream transport.
#[derive(Debug, Clone)]
pub struct DohUpstream {
    pub options: UpstreamOptions,
    pub enable_http3: bool,
}

/// Descriptor for DoT (TLS) upstream transport.
#[derive(Debug, Clone)]
pub struct DotUpstream {
    pub options: UpstreamOptions,
}

/// Descriptor for DoQ (QUIC ALPN `"doq"`) upstream transport.
#[derive(Debug, Clone)]
pub struct DoqUpstream {
    pub options: UpstreamOptions,
}

/// Descriptor for DNSCrypt (`XSalsa20-Poly1305` / `XChaCha20-Poly1305`) upstream transport.
#[derive(Debug, Clone)]
pub struct DnscryptUpstream {
    pub options: UpstreamOptions,
    pub crypto: CryptoConstruction,
}

/// Validate a fallback domain pattern against allowed alphabet `a-zA-Z0-9_-.*`
/// and reject trailing wildcards (`"example.*"`).
pub fn validate_fallback_pattern(pattern: &str) -> Result<(), FallbackPatternError> {
    if pattern.is_empty() {
        return Err(FallbackPatternError::Empty);
    }
    for ch in pattern.chars() {
        let valid = ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | '*');
        if !valid {
            return Err(FallbackPatternError::InvalidChar(ch));
        }
    }
    if pattern.ends_with('*') {
        return Err(FallbackPatternError::TrailingWildcard(pattern.to_string()));
    }
    Ok(())
}

/// Match a queried domain against a validated fallback wildcard pattern.
pub fn match_fallback_domain(domain: &str, pattern: &str) -> bool {
    let dom = domain.trim_end_matches('.').to_ascii_lowercase();
    let pat = pattern.trim_end_matches('.').to_ascii_lowercase();
    if let Some(suffix) = pat.strip_prefix("*.") {
        dom == suffix || dom.ends_with(&format!(".{suffix}"))
    } else if pat.contains('*') {
        wildcard_match(&dom, &pat)
    } else {
        dom == pat
    }
}

fn wildcard_match(text: &str, pattern: &str) -> bool {
    let (tb, pb) = (text.as_bytes(), pattern.as_bytes());
    let (mut ti, mut pi) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < tb.len() {
        if pi < pb.len() && pb[pi] == tb[ti] {
            ti += 1;
            pi += 1;
        } else if pi < pb.len() && pb[pi] == b'*' {
            star = Some(pi);
            pi += 1;
            match_idx = ti;
        } else if let Some(s) = star {
            pi = s + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < pb.len() && pb[pi] == b'*' {
        pi += 1;
    }
    pi == pb.len()
}

/// Synthesize a negative-cache SOA record with exact verified intervals.
pub fn create_negative_soa_record(qname: &str, retry_sec: u32, unix_now: u32) -> DnsRecord {
    let clean_qname = if qname.is_empty() { "." } else { qname };
    let rname = if clean_qname == "." {
        "hostmaster.".to_string()
    } else if clean_qname.ends_with('.') {
        format!("hostmaster.{clean_qname}")
    } else {
        format!("hostmaster.{clean_qname}.")
    };

    DnsRecord {
        name: clean_qname.to_string(),
        rr_type: RR_TYPE_SOA,
        rr_class: 1,
        ttl: retry_sec,
        rdata: DnsRdata::Soa(SoaData {
            mname: NEGATIVE_SOA_MNAME.to_string(),
            rname,
            serial: unix_now.wrapping_add(100_500),
            refresh: NEGATIVE_SOA_REFRESH_SEC,
            retry: retry_sec,
            expire: NEGATIVE_SOA_EXPIRE_SEC,
            minimum: NEGATIVE_SOA_MIN_TTL_SEC,
        }),
    }
}

/// Race multiple upstream transports in parallel and return the first `Ok` response.
pub fn race_upstreams(
    upstreams: &[Arc<dyn UpstreamTransport>],
    req: &DnsPacket,
) -> Result<(DnsPacket, i32), UpstreamError> {
    if upstreams.is_empty() {
        return Err(UpstreamError::AllFailed);
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let total = upstreams.len();
    for up in upstreams {
        let tx = tx.clone();
        let up = Arc::clone(up);
        let req = req.clone();
        thread::spawn(move || {
            let id = up.id();
            let res = up.exchange(&req).map(|pkt| (pkt, id));
            let _ = tx.send(res);
        });
    }
    drop(tx);

    let mut last_err = UpstreamError::AllFailed;
    for _ in 0..total {
        match rx.recv() {
            Ok(Ok(ok)) => return Ok(ok),
            Ok(Err(err)) => last_err = err,
            Err(_) => break,
        }
    }
    Err(last_err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::RR_TYPE_A;

    struct StubUpstream {
        id: i32,
        fail: bool,
    }

    impl UpstreamTransport for StubUpstream {
        fn id(&self) -> i32 {
            self.id
        }
        fn address(&self) -> &str {
            "stub://local"
        }
        fn protocol(&self) -> StampProto {
            StampProto::Plain
        }
        fn alpn(&self) -> Option<&'static [u8]> {
            None
        }
        fn exchange(&self, req: &DnsPacket) -> Result<DnsPacket, UpstreamError> {
            if self.fail {
                Err(UpstreamError::Transport("simulated failure".into()))
            } else {
                let mut resp = req.clone();
                resp.is_response = true;
                Ok(resp)
            }
        }
    }

    #[test]
    fn fallback_pattern_validation_matches_spec() {
        assert_eq!(validate_fallback_pattern("*.local"), Ok(()));
        assert_eq!(validate_fallback_pattern("corp.internal-1_test."), Ok(()));
        assert!(matches!(
            validate_fallback_pattern("example.*"),
            Err(FallbackPatternError::TrailingWildcard(_))
        ));
        assert!(matches!(
            validate_fallback_pattern("bad$domain"),
            Err(FallbackPatternError::InvalidChar('$'))
        ));
        assert!(match_fallback_domain("printer.local.", "*.local"));
        assert!(!match_fallback_domain("example.org", "*.local"));
    }

    #[test]
    fn crypto_construction_dispatch() {
        assert_eq!(
            CryptoConstruction::from_u8(1),
            Ok(CryptoConstruction::XSalsa20Poly1305)
        );
        assert_eq!(
            CryptoConstruction::from_u8(2),
            Ok(CryptoConstruction::XChaCha20Poly1305)
        );
        assert!(CryptoConstruction::from_u8(99).is_err());
    }

    #[test]
    fn negative_soa_uses_clean_sievewire_mname_and_exact_timings() {
        let soa = create_negative_soa_record("blocked.example.", 900, 1_700_000_000);
        assert_eq!(soa.rr_type, RR_TYPE_SOA);
        assert_eq!(soa.ttl, 900);
        if let DnsRdata::Soa(data) = soa.rdata {
            assert_eq!(data.mname, "fake-for-negative-caching.sievewire.local.");
            assert_eq!(data.rname, "hostmaster.blocked.example.");
            assert_eq!(data.serial, 1_700_100_500);
            assert_eq!(data.refresh, 1800);
            assert_eq!(data.retry, 900);
            assert_eq!(data.expire, 604_800);
            assert_eq!(data.minimum, 86_400);
        } else {
            panic!("expected SOA rdata");
        }
    }

    #[test]
    fn parallel_upstream_race_returns_first_success() {
        let upstreams: Vec<Arc<dyn UpstreamTransport>> = vec![
            Arc::new(StubUpstream { id: 1, fail: true }),
            Arc::new(StubUpstream { id: 2, fail: false }),
        ];
        let req = DnsPacket::query(42, "example.org.", RR_TYPE_A, 1);
        let (pkt, winner) = race_upstreams(&upstreams, &req).unwrap();
        assert_eq!(winner, 2);
        assert!(pkt.is_response);
        assert_eq!(pkt.id, 42);
    }
}

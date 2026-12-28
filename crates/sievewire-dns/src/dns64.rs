//! DNS64 prefix discovery (RFC 7050) and IPv4-embedded IPv6 synthesis (RFC 6052).

use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Well-known RFC 7050 `ipv4only.arpa.` sentinel IPv4 addresses.
pub const IPV4_ONLY_SENTINELS: [[u8; 4]; 2] = [[192, 0, 0, 170], [192, 0, 0, 171]];

/// Well-known RFC 7050 discovery query name.
pub const IPV4_ONLY_ARPA: &str = "ipv4only.arpa.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum Ipv6SynthError {
    #[error("Invalid Pref64::/n")]
    InvalidPref64,
    #[error("Invalid IPv4 addr")]
    InvalidIpv4,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dns64Settings {
    pub upstreams: Vec<String>,
    pub max_tries: u32,
    pub wait_time_ms: u32,
}

impl Default for Dns64Settings {
    fn default() -> Self {
        Self {
            upstreams: Vec::new(),
            max_tries: 3,
            wait_time_ms: 1000,
        }
    }
}

/// Validates RFC 6052 Pref64 byte length (`/32, /40, /48, /56, /64, /96`).
/// For `/96` (`len == 12`), byte index `8` must be `0`.
pub fn is_valid_pref64_len(pref64: &[u8]) -> bool {
    let len = pref64.len();
    (4..=8).contains(&len) || (len == 12 && pref64[8] == 0)
}

/// RFC 6052 prefix extractor against the two RFC 7050 sentinel IPv4 addresses.
///
/// - Rejects any address where byte `8 != 0`.
/// - Fast-paths `/96` when sentinel sits at offset `12..16`.
/// - Otherwise removes byte `8` (forming a 15-byte slice) and requires a **unique**
///   sentinel match (`first == last`) at offset `4..=8` (`/32, /40, /48, /56, /64`).
pub fn extract_prefix_from_aaaa(addr: &[u8; 16]) -> Option<Vec<u8>> {
    if addr[8] != 0 {
        return None;
    }

    // Fast path for /96 prefix.
    if IPV4_ONLY_SENTINELS.iter().any(|s| &addr[12..16] == s) {
        return Some(addr[..12].to_vec());
    }

    // Remove RFC 6052 reserved `u` byte at index 8 -> 15-byte slice.
    let mut compact = [0u8; 15];
    compact[..8].copy_from_slice(&addr[..8]);
    compact[8..15].copy_from_slice(&addr[9..16]);

    let mut matched_offset: Option<usize> = None;
    for sentinel in &IPV4_ONLY_SENTINELS {
        let mut first: Option<usize> = None;
        let mut last: Option<usize> = None;
        for offset in 4..=8 {
            if &compact[offset..offset + 4] == sentinel {
                if first.is_none() {
                    first = Some(offset);
                }
                last = Some(offset);
            }
        }
        // Require unique match for this sentinel.
        match (first, last) {
            (Some(f), Some(l)) if f == l => {
                if matched_offset.is_some() && matched_offset != Some(f) {
                    return None;
                }
                matched_offset = Some(f);
            }
            (Some(_), Some(_)) => return None,
            _ => {}
        }
    }

    matched_offset.map(|len| addr[..len].to_vec())
}

/// Synthesize an RFC 6052 IPv4-embedded IPv6 address, skipping reserved byte index `8`.
pub fn synthesize_ipv4_embedded_ipv6_address(
    pref64: &[u8],
    ipv4: &[u8],
) -> Result<[u8; 16], Ipv6SynthError> {
    if !is_valid_pref64_len(pref64) {
        return Err(Ipv6SynthError::InvalidPref64);
    }
    if ipv4.len() != 4 {
        return Err(Ipv6SynthError::InvalidIpv4);
    }

    let mut out = [0u8; 16];
    out[..pref64.len()].copy_from_slice(pref64);

    let mut pos = pref64.len();
    let mut i = 0usize;
    while pos < 16 && i < 4 {
        if pos != 8 {
            out[pos] = ipv4[i];
            i += 1;
        }
        pos += 1;
    }

    Ok(out)
}

/// Convenience helper returning an `Ipv6Addr`.
pub fn synthesize_ipv6_addr(pref64: &[u8], ipv4: Ipv4Addr) -> Result<Ipv6Addr, Ipv6SynthError> {
    let octets = synthesize_ipv4_embedded_ipv6_address(pref64, &ipv4.octets())?;
    Ok(Ipv6Addr::from(octets))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthesizes_rfc6052_slash96() {
        let pref96: [u8; 12] = [0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0];
        let ipv6 = synthesize_ipv6_addr(&pref96, Ipv4Addr::new(192, 0, 2, 33)).unwrap();
        assert_eq!(ipv6, "64:ff9b::c000:221".parse::<Ipv6Addr>().unwrap());
    }

    #[test]
    fn synthesizes_rfc6052_slash64_skipping_byte_8() {
        let pref64: [u8; 8] = [0x20, 0x01, 0x0d, 0xb8, 0x01, 0x22, 0x03, 0x44];
        let bytes = synthesize_ipv4_embedded_ipv6_address(&pref64, &[192, 0, 2, 33]).unwrap();
        assert_eq!(bytes[8], 0x00);
        assert_eq!(&bytes[9..13], &[192, 0, 2, 33]);
    }

    #[test]
    fn rejects_invalid_pref64_byte_8_nonzero_and_bad_lengths() {
        let bad_96 = [0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0x01, 0, 0, 0];
        assert_eq!(
            synthesize_ipv4_embedded_ipv6_address(&bad_96, &[192, 0, 2, 33]),
            Err(Ipv6SynthError::InvalidPref64)
        );
        assert_eq!(
            synthesize_ipv4_embedded_ipv6_address(&[0u8; 10], &[192, 0, 2, 33]),
            Err(Ipv6SynthError::InvalidPref64)
        );
        assert_eq!(
            synthesize_ipv4_embedded_ipv6_address(&[0x20, 0x01, 0x0d, 0xb8], &[192, 0, 2]),
            Err(Ipv6SynthError::InvalidIpv4)
        );
    }

    #[test]
    fn extracts_slash96_and_slash64_prefixes_from_aaaa() {
        let aaaa_96 = "64:ff9b::192.0.0.170"
            .parse::<Ipv6Addr>()
            .unwrap()
            .octets();
        assert_eq!(
            extract_prefix_from_aaaa(&aaaa_96),
            Some(vec![0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0])
        );

        let pref64 = [0x20, 0x01, 0x0d, 0xb8, 0x01, 0x22, 0x03, 0x44];
        let aaaa_64 = synthesize_ipv4_embedded_ipv6_address(&pref64, &IPV4_ONLY_SENTINELS[1])
            .unwrap();
        assert_eq!(extract_prefix_from_aaaa(&aaaa_64), Some(pref64.to_vec()));

        let mut bad_byte8 = aaaa_96;
        bad_byte8[8] = 1;
        assert_eq!(extract_prefix_from_aaaa(&bad_byte8), None);
    }
}

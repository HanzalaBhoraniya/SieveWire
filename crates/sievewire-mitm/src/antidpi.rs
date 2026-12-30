//! Anti-DPI first-packet transforms:
//! - Exact `SplitPosition (0..5)` offset math and 2-record TLS ClientHello splitter
//! - HTTP `IncreaseFirstPacketSize` (configurable Cookie padding, `15 x 357 B = +5,355 B` default)
//! - Length-preserving HTTP `HttpSpaceJuggling` (`"GET "` -> `"GET  "`, `"Host: "` -> `"Host:"`)

use rand::distributions::Alphanumeric;
use rand::Rng;
use serde::{Deserialize, Serialize};

/// Default Cookie padding count and random token length yielding `15 * (22 + 333 + 2) = 5,355` B.
pub const DEFAULT_PAD_COOKIES: usize = 15;
pub const DEFAULT_PAD_VALUE_LEN: usize = 333;
pub const DEFAULT_COOKIE_PREFIX: &str = "Cookie: ___Shortbread=";

/// Exact `AGSplitPosition` (`0..5`) enum matching specs/03 §3.5 A.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum SplitPosition {
    TcpFixed = 0,
    Fixed = 1,
    SniStart = 2,
    SniEnd = 3,
    SniMiddle = 4,
    SniRandom = 5,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AntiDpiConfig {
    pub enabled: bool,
    pub strategy: SplitPosition,
    pub client_hello_fragment_size: usize,
    pub http_fragment_size: usize,
    pub split_delay_ms: u32,
    pub http_space_juggling: bool,
    pub increase_first_packet_size: bool,
    pub pad_cookie_count: usize,
    pub pad_value_len: usize,
}

impl Default for AntiDpiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            strategy: SplitPosition::SniMiddle,
            client_hello_fragment_size: 40,
            http_fragment_size: 0,
            split_delay_ms: 0,
            http_space_juggling: false,
            increase_first_packet_size: false,
            pad_cookie_count: DEFAULT_PAD_COOKIES,
            pad_value_len: DEFAULT_PAD_VALUE_LEN,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitResult {
    pub split_pos: usize,
    pub tcp_split_offset: usize,
    pub record_rewritten: bool,
    pub part1: Vec<u8>,
    pub part2: Vec<u8>,
}

/// Resolve the exact byte split offset for strategies `0..5`.
pub fn resolve_split_pos(
    pkt_len: usize,
    sni_offset: usize,
    sni_len: usize,
    strategy: SplitPosition,
    fragment_size: usize,
) -> usize {
    match strategy {
        SplitPosition::TcpFixed | SplitPosition::Fixed => {
            if fragment_size > 0 && fragment_size < pkt_len {
                fragment_size
            } else {
                pkt_len
            }
        }
        SplitPosition::SniStart => {
            if sni_offset < 9 {
                sni_offset
            } else {
                sni_offset - 9
            }
        }
        SplitPosition::SniEnd => sni_offset.saturating_add(sni_len),
        SplitPosition::SniMiddle => sni_offset.saturating_add(sni_len >> 1),
        SplitPosition::SniRandom => {
            if sni_len == 0 {
                sni_offset
            } else {
                let offset = rand::thread_rng().gen_range(0..sni_len);
                sni_offset.saturating_add(offset)
            }
        }
    }
}

/// Split a TLS ClientHello packet into two fragments, rewriting the single TLS record
/// header into two valid TLS records when `strategy > TcpFixed` and `split_pos > 5`.
pub fn split_tls_client_hello(
    pkt: &[u8],
    sni_offset: usize,
    sni_len: usize,
    strategy: SplitPosition,
    fragment_size: usize,
) -> SplitResult {
    let split_pos = resolve_split_pos(pkt.len(), sni_offset, sni_len, strategy, fragment_size);

    if strategy as u8 > SplitPosition::TcpFixed as u8 && split_pos > 5 && split_pos < pkt.len() {
        // Rewrite into 2 TLS records: [5-byte hdr][rec1_payload][5-byte hdr][rec2_payload]
        let rec_type = pkt[0];
        let ver_hi = pkt[1];
        let ver_lo = pkt[2];

        let rec1_payload_len = split_pos - 5;
        let rec1_payload = &pkt[5..split_pos];
        let rec2_payload = &pkt[split_pos..];

        let mut part1 = Vec::with_capacity(5 + rec1_payload_len);
        part1.push(rec_type);
        part1.push(ver_hi);
        part1.push(ver_lo);
        part1.extend_from_slice(&(rec1_payload_len as u16).to_be_bytes());
        part1.extend_from_slice(rec1_payload);

        let mut part2 = Vec::with_capacity(5 + rec2_payload.len());
        part2.push(rec_type);
        part2.push(ver_hi);
        part2.push(ver_lo);
        part2.extend_from_slice(&(rec2_payload.len() as u16).to_be_bytes());
        part2.extend_from_slice(rec2_payload);

        let tcp_split_offset = split_pos + 5;
        return SplitResult {
            split_pos,
            tcp_split_offset,
            record_rewritten: true,
            part1,
            part2,
        };
    }

    let safe = split_pos.min(pkt.len());
    SplitResult {
        split_pos,
        tcp_split_offset: safe,
        record_rewritten: false,
        part1: pkt[..safe].to_vec(),
        part2: pkt[safe..].to_vec(),
    }
}

/// Insert configurable Cookie padding headers immediately before `"Host: "`.
/// With default settings (`15` × `333` chars), inserts exactly `5,355` bytes.
pub fn increase_first_packet_size(http_req: &[u8], cookie_count: usize, value_len: usize) -> Vec<u8> {
    const NEEDLE: &[u8] = b"Host: ";
    let Some(idx) = http_req.windows(NEEDLE.len()).position(|w| w == NEEDLE) else {
        return http_req.to_vec();
    };

    let mut rng = rand::thread_rng();
    let mut pad = Vec::with_capacity(cookie_count * (DEFAULT_COOKIE_PREFIX.len() + value_len + 2));
    for _ in 0..cookie_count {
        pad.extend_from_slice(DEFAULT_COOKIE_PREFIX.as_bytes());
        for _ in 0..value_len {
            let ch = rng.sample(Alphanumeric);
            pad.push(ch);
        }
        pad.extend_from_slice(b"\r\n");
    }

    let mut out = Vec::with_capacity(http_req.len() + pad.len());
    out.extend_from_slice(&http_req[..idx]);
    out.extend_from_slice(&pad);
    out.extend_from_slice(&http_req[idx..]);
    out
}

/// Length-preserving HTTP space juggling on raw bytes:
/// replaces first `b"GET "` with `b"GET  "` and first `b"Host: "` with `b"Host:"`.
pub fn http_space_juggling(http_req: &[u8]) -> Vec<u8> {
    let mut out = http_req.to_vec();
    if let Some(idx) = out.windows(4).position(|w| w == b"GET ") {
        out.insert(idx + 4, b' ');
    }
    if let Some(idx) = out.windows(6).position(|w| w == b"Host: ") {
        out.remove(idx + 5);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sni_middle_split_matches_exact_spec_vector() {
        let mut pkt = vec![0x16, 0x03, 0x01, 0x00, 0xfb];
        pkt.resize(256, 0xaa);

        let res = split_tls_client_hello(&pkt, 120, 12, SplitPosition::SniMiddle, 0);
        assert!(res.record_rewritten);
        assert_eq!(res.split_pos, 126);
        assert_eq!(res.tcp_split_offset, 131);
        let rec1_len = u16::from_be_bytes([res.part1[3], res.part1[4]]);
        assert_eq!(rec1_len, 121);
        assert_eq!(res.part1.len(), 126);
        assert_eq!(res.part2[0], 0x16);
    }

    #[test]
    fn increase_first_packet_size_adds_5355_bytes_before_host() {
        let req = b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n";
        let padded = increase_first_packet_size(req, DEFAULT_PAD_COOKIES, DEFAULT_PAD_VALUE_LEN);
        assert_eq!(padded.len() - req.len(), 5_355);
        let padded_str = String::from_utf8(padded).unwrap();
        assert!(padded_str.contains("Cookie: ___Shortbread="));
        assert!(padded_str.ends_with("Host: example.org\r\n\r\n"));
    }

    #[test]
    fn http_space_juggling_is_length_preserving() {
        let req = b"GET /p HTTP/1.1\r\nHost: example.org\r\n";
        let juggled = http_space_juggling(req);
        assert_eq!(juggled.len(), req.len());
        assert_eq!(
            String::from_utf8(juggled).unwrap(),
            "GET  /p HTTP/1.1\r\nHost:example.org\r\n"
        );
    }

    #[test]
    fn http_space_juggling_preserves_non_utf8_bytes() {
        let req = b"GET /p HTTP/1.1\r\nHost: example.org\r\nX-Raw: \xff\xfe\x00\r\n";
        let juggled = http_space_juggling(req);
        assert_eq!(juggled.len(), req.len());
        assert_eq!(
            juggled.as_slice(),
            b"GET  /p HTTP/1.1\r\nHost:example.org\r\nX-Raw: \xff\xfe\x00\r\n"
        );
    }
}

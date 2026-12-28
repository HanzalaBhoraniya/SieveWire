//! SVCB (`TYPE 64`) and HTTPS (`TYPE 65`) `SvcParams` TLV walker and rewriter.
//!
//! Supports stripping `ECH` (`key=5`, respecting per-listener override), stripping
//! `"h3"` from `ALPN` (`key=1`, dropping the entire TLV if empty), and rewriting
//! `ipv4hint` (`key=4`) and `ipv6hint` (`key=6`) to configured blocking IPs while
//! copying all other TLVs verbatim.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::cache::{DnsPacket, DnsRdata, RR_TYPE_HTTPS, RR_TYPE_SVCB};

pub const SVC_PARAM_ALPN: u16 = 1;
pub const SVC_PARAM_IPV4_HINT: u16 = 4;
pub const SVC_PARAM_ECH: u16 = 5;
pub const SVC_PARAM_IPV6_HINT: u16 = 6;

#[derive(Debug, Clone, Default)]
pub struct SvcbRewriteOptions {
    pub block_ech: bool,
    pub block_h3_alpn: bool,
    pub blocking_ipv4_hint: Option<Ipv4Addr>,
    pub blocking_ipv6_hint: Option<Ipv6Addr>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SvcbRewriteStats {
    pub ech_removed: usize,
    pub h3_removed: usize,
    pub ipv4_hints_rewritten: usize,
    pub ipv6_hints_rewritten: usize,
}

/// Bounds-checked TLV parser for wire-format `SvcParams`.
pub fn parse_svc_params(raw: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset + 4 <= raw.len() {
        let key = u16::from_be_bytes([raw[offset], raw[offset + 1]]);
        let len = u16::from_be_bytes([raw[offset + 2], raw[offset + 3]]) as usize;
        offset += 4;
        if offset + len > raw.len() {
            break;
        }
        out.push((key, raw[offset..offset + len].to_vec()));
        offset += len;
    }
    out
}

/// Encode `SvcParams` TLVs back to big-endian wire format.
pub fn encode_svc_params(params: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (key, value) in params {
        out.extend_from_slice(&key.to_be_bytes());
        out.extend_from_slice(&(value.len() as u16).to_be_bytes());
        out.extend_from_slice(value);
    }
    out
}

/// Strip length-prefixed `"h3"` token from an `ALPN` TLV value (`key=1`).
/// Returns `(rebuilt_value, was_modified)`.
pub fn strip_h3_from_alpn(alpn_value: &[u8]) -> (Vec<u8>, bool) {
    let mut rebuilt = Vec::with_capacity(alpn_value.len());
    let mut modified = false;
    let mut pos = 0usize;
    while pos < alpn_value.len() {
        let plen = alpn_value[pos] as usize;
        if pos + 1 + plen > alpn_value.len() {
            break;
        }
        let proto = &alpn_value[pos + 1..pos + 1 + plen];
        if plen == 2 && proto == b"h3" {
            modified = true;
        } else {
            rebuilt.push(plen as u8);
            rebuilt.extend_from_slice(proto);
        }
        pos += 1 + plen;
    }
    (rebuilt, modified)
}

/// Rewrite a single `SvcParams` wire buffer according to options and optional
/// per-listener `block_ech` override.
pub fn rewrite_svc_params_wire(
    raw: &[u8],
    opts: &SvcbRewriteOptions,
    block_ech_override: Option<bool>,
) -> (Vec<u8>, SvcbRewriteStats) {
    let effective_block_ech = block_ech_override.unwrap_or(opts.block_ech);
    let parsed = parse_svc_params(raw);
    let mut out = Vec::with_capacity(parsed.len());
    let mut stats = SvcbRewriteStats::default();

    for (key, value) in parsed {
        match key {
            SVC_PARAM_ECH if effective_block_ech => {
                stats.ech_removed += 1;
            }
            SVC_PARAM_ALPN if opts.block_h3_alpn => {
                let (rebuilt, modified) = strip_h3_from_alpn(&value);
                if modified {
                    stats.h3_removed += 1;
                }
                if !rebuilt.is_empty() {
                    out.push((key, rebuilt));
                }
            }
            SVC_PARAM_IPV4_HINT => {
                if let Some(ip4) = opts.blocking_ipv4_hint {
                    stats.ipv4_hints_rewritten += 1;
                    out.push((key, ip4.octets().to_vec()));
                } else {
                    out.push((key, value));
                }
            }
            SVC_PARAM_IPV6_HINT => {
                if let Some(ip6) = opts.blocking_ipv6_hint {
                    stats.ipv6_hints_rewritten += 1;
                    out.push((key, ip6.octets().to_vec()));
                } else {
                    out.push((key, value));
                }
            }
            _ => out.push((key, value)),
        }
    }

    (encode_svc_params(&out), stats)
}

/// Apply SVCB/HTTPS TLV rewrites to all matching Answer records in `pkt`.
pub fn rewrite_packet_svcb_https(
    pkt: &mut DnsPacket,
    opts: &SvcbRewriteOptions,
    block_ech_override: Option<bool>,
) -> SvcbRewriteStats {
    let mut total = SvcbRewriteStats::default();
    for rr in &mut pkt.answer {
        if rr.rr_type != RR_TYPE_SVCB && rr.rr_type != RR_TYPE_HTTPS {
            continue;
        }
        let params_wire = match &mut rr.rdata {
            DnsRdata::Svcb { params_wire, .. } | DnsRdata::Https { params_wire, .. } => params_wire,
            _ => continue,
        };
        let (rebuilt, s) = rewrite_svc_params_wire(params_wire, opts, block_ech_override);
        *params_wire = rebuilt;
        total.ech_removed += s.ech_removed;
        total.h3_removed += s.h3_removed;
        total.ipv4_hints_rewritten += s.ipv4_hints_rewritten;
        total.ipv6_hints_rewritten += s.ipv6_hints_rewritten;
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_ech_and_h3_and_rewrites_ip_hints() {
        let alpn_h3_h2 = vec![2, b'h', b'3', 2, b'h', b'2'];
        let ech_blob = vec![0xde, 0xad, 0xbe, 0xef];
        let v4_hint = Ipv4Addr::new(192, 0, 2, 10).octets().to_vec();
        let v6_hint = "2001:db8::10".parse::<Ipv6Addr>().unwrap().octets().to_vec();
        let custom_tlv = vec![1, 2, 3];

        let wire = encode_svc_params(&[
            (SVC_PARAM_ALPN, alpn_h3_h2),
            (SVC_PARAM_IPV4_HINT, v4_hint),
            (SVC_PARAM_ECH, ech_blob.clone()),
            (SVC_PARAM_IPV6_HINT, v6_hint),
            (65001, custom_tlv.clone()),
        ]);

        let opts = SvcbRewriteOptions {
            block_ech: true,
            block_h3_alpn: true,
            blocking_ipv4_hint: Some(Ipv4Addr::UNSPECIFIED),
            blocking_ipv6_hint: Some(Ipv6Addr::UNSPECIFIED),
        };
        let (rewritten, stats) = rewrite_svc_params_wire(&wire, &opts, None);
        assert_eq!(stats.ech_removed, 1);
        assert_eq!(stats.h3_removed, 1);
        assert_eq!(stats.ipv4_hints_rewritten, 1);
        assert_eq!(stats.ipv6_hints_rewritten, 1);

        let parsed = parse_svc_params(&rewritten);
        assert_eq!(parsed.len(), 4);
        assert_eq!(parsed[0], (SVC_PARAM_ALPN, vec![2, b'h', b'2']));
        assert_eq!(parsed[1], (SVC_PARAM_IPV4_HINT, vec![0, 0, 0, 0]));
        assert_eq!(parsed[2], (SVC_PARAM_IPV6_HINT, vec![0u8; 16]));
        assert_eq!(parsed[3], (65001, custom_tlv));

        // Per-listener override disables ECH stripping.
        let (kept_ech, kept_stats) = rewrite_svc_params_wire(&wire, &opts, Some(false));
        assert_eq!(kept_stats.ech_removed, 0);
        assert!(parse_svc_params(&kept_ech)
            .iter()
            .any(|(k, v)| *k == SVC_PARAM_ECH && *v == ech_blob));
    }

    #[test]
    fn drops_entire_alpn_tlv_when_h3_was_only_protocol() {
        let wire = encode_svc_params(&[(SVC_PARAM_ALPN, vec![2, b'h', b'3'])]);
        let opts = SvcbRewriteOptions {
            block_h3_alpn: true,
            ..SvcbRewriteOptions::default()
        };
        let (rewritten, stats) = rewrite_svc_params_wire(&wire, &opts, None);
        assert_eq!(stats.h3_removed, 1);
        assert!(rewritten.is_empty());
    }
}

//! DNS blocking mode synthesis (`0..3`), `$dnsrewrite`, and rule generation helpers.

use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::cache::{
    DnsPacket, DnsRdata, DnsRecord, RCODE_NOERROR, RCODE_NXDOMAIN, RCODE_REFUSED, RR_TYPE_A,
    RR_TYPE_AAAA, RR_TYPE_CNAME, RR_TYPE_HTTPS, RR_TYPE_SVCB,
};
use crate::svcb::{rewrite_packet_svcb_https, SvcbRewriteOptions};
use crate::upstreams::create_negative_soa_record;

/// Negative SOA TTL/retry used for `NXDOMAIN` and empty `NOERROR` blocked replies.
pub const BLOCKED_NEGATIVE_SOA_TTL_SEC: u32 = 900;

/// Rule generation option bitmask flags.
pub const RULE_GEN_IMPORTANT: u32 = 1;
pub const RULE_GEN_DNSTYPE: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum BlockingMode {
    Refused = 0,
    NxDomain = 1,
    Address = 2,
    UnspecifiedAddress = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum DnsBlockingReason {
    None = 0,
    MozillaDohDetection = 1,
    Ddr = 2,
    Ipv6 = 3,
    QueryMatchedByRule = 4,
    CnameMatchedByRule = 5,
    IpMatchedByRule = 6,
    HttpsMatchedByRule = 7,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleKind {
    Adblock,
    Hosts,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockingConfig {
    pub adblock_mode: BlockingMode,
    pub hosts_mode: BlockingMode,
    pub custom_blocking_ipv4: Option<Ipv4Addr>,
    pub custom_blocking_ipv6: Option<Ipv6Addr>,
    pub blocked_response_ttl_sec: u32,
}

impl Default for BlockingConfig {
    fn default() -> Self {
        Self {
            adblock_mode: BlockingMode::Refused,
            hosts_mode: BlockingMode::UnspecifiedAddress,
            custom_blocking_ipv4: None,
            custom_blocking_ipv6: None,
            blocked_response_ttl_sec: 3600,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRewriteDirective {
    pub rcode: Option<u8>,
    pub rr_type: Option<u16>,
    pub value: Option<String>,
    pub is_important: bool,
}

impl DnsRewriteDirective {
    /// Returns true if this rewrite directive points to a CNAME target that requires
    /// a secondary upstream resolution (trailing dot trimmed).
    pub fn cname_target(&self) -> Option<&str> {
        if self.rr_type == Some(RR_TYPE_CNAME) {
            self.value.as_deref().map(|v| v.trim_end_matches('.'))
        } else {
            None
        }
    }
}

/// Select the winning `$dnsrewrite` directive (prioritizes `$important`).
pub fn select_dnsrewrite_directive<'a>(
    candidates: &'a [DnsRewriteDirective],
) -> Option<&'a DnsRewriteDirective> {
    candidates
        .iter()
        .find(|d| d.is_important)
        .or_else(|| candidates.first())
}

/// Synthesize a blocked DNS response honoring separate Adblock vs Hosts modes (`0..3`).
pub fn synthesize_blocked_response(
    req: &DnsPacket,
    rule_kind: RuleKind,
    cfg: &BlockingConfig,
    unix_now: u32,
) -> DnsPacket {
    let mode = match rule_kind {
        RuleKind::Adblock => cfg.adblock_mode,
        RuleKind::Hosts => cfg.hosts_mode,
    };
    let q = req.primary_question();
    let qname = q.map(|x| x.name.as_str()).unwrap_or(".");
    let qtype = q.map(|x| x.qtype).unwrap_or(RR_TYPE_A);

    let mut resp = DnsPacket {
        id: req.id,
        is_response: true,
        rd: req.rd,
        questions: req.questions.clone(),
        ..DnsPacket::default()
    };

    match mode {
        BlockingMode::Refused => {
            resp.rcode = RCODE_REFUSED;
        }
        BlockingMode::NxDomain => {
            resp.rcode = RCODE_NXDOMAIN;
            resp.authority.push(create_negative_soa_record(
                qname,
                BLOCKED_NEGATIVE_SOA_TTL_SEC,
                unix_now,
            ));
        }
        BlockingMode::Address => {
            let v4 = cfg.custom_blocking_ipv4.unwrap_or(Ipv4Addr::UNSPECIFIED);
            let v6 = cfg.custom_blocking_ipv6.unwrap_or(Ipv6Addr::UNSPECIFIED);
            match qtype {
                RR_TYPE_A => {
                    resp.rcode = RCODE_NOERROR;
                    resp.answer.push(DnsRecord {
                        name: qname.to_string(),
                        rr_type: RR_TYPE_A,
                        rr_class: 1,
                        ttl: cfg.blocked_response_ttl_sec,
                        rdata: DnsRdata::A(v4),
                    });
                }
                RR_TYPE_AAAA => {
                    resp.rcode = RCODE_NOERROR;
                    resp.answer.push(DnsRecord {
                        name: qname.to_string(),
                        rr_type: RR_TYPE_AAAA,
                        rr_class: 1,
                        ttl: cfg.blocked_response_ttl_sec,
                        rdata: DnsRdata::Aaaa(v6),
                    });
                }
                RR_TYPE_HTTPS | RR_TYPE_SVCB => {
                    resp.rcode = RCODE_NOERROR;
                    let opts = SvcbRewriteOptions {
                        block_ech: false,
                        block_h3_alpn: false,
                        blocking_ipv4_hint: Some(v4),
                        blocking_ipv6_hint: Some(v6),
                    };
                    let _ = rewrite_packet_svcb_https(&mut resp, &opts, None);
                    resp.authority.push(create_negative_soa_record(
                        qname,
                        BLOCKED_NEGATIVE_SOA_TTL_SEC,
                        unix_now,
                    ));
                }
                _ => {
                    resp.rcode = RCODE_NOERROR;
                    resp.authority.push(create_negative_soa_record(
                        qname,
                        BLOCKED_NEGATIVE_SOA_TTL_SEC,
                        unix_now,
                    ));
                }
            }
        }
        BlockingMode::UnspecifiedAddress => match qtype {
            RR_TYPE_A => {
                resp.rcode = RCODE_NOERROR;
                resp.answer.push(DnsRecord {
                    name: qname.to_string(),
                    rr_type: RR_TYPE_A,
                    rr_class: 1,
                    ttl: cfg.blocked_response_ttl_sec,
                    rdata: DnsRdata::A(Ipv4Addr::UNSPECIFIED),
                });
            }
            RR_TYPE_AAAA => {
                resp.rcode = RCODE_NOERROR;
                resp.answer.push(DnsRecord {
                    name: qname.to_string(),
                    rr_type: RR_TYPE_AAAA,
                    rr_class: 1,
                    ttl: cfg.blocked_response_ttl_sec,
                    rdata: DnsRdata::Aaaa(Ipv6Addr::UNSPECIFIED),
                });
            }
            _ => {
                resp.rcode = RCODE_NOERROR;
                resp.authority.push(create_negative_soa_record(
                    qname,
                    BLOCKED_NEGATIVE_SOA_TTL_SEC,
                    unix_now,
                ));
            }
        },
    }

    resp
}

/// Apply `AGRGO_DNSTYPE (2)` and `AGRGO_IMPORTANT (1)` options to a DNS rule template,
/// converting the leading `,` into `$` as required by DNS filter syntax.
pub fn generate_rule_with_options(template: &str, qtype_name: &str, options: u32) -> String {
    let mut suffix = String::new();
    if (options & RULE_GEN_DNSTYPE) != 0 && !qtype_name.is_empty() {
        suffix.push_str(&format!(",dnstype={qtype_name}"));
    }
    if (options & RULE_GEN_IMPORTANT) != 0 {
        suffix.push_str(",important");
    }
    if suffix.is_empty() {
        return template.to_string();
    }
    if !template.contains('$') {
        if let Some(rest) = suffix.strip_prefix(',') {
            return format!("{template}${rest}");
        }
    }
    format!("{template}{suffix}")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsFilteringLogAction {
    pub templates: Vec<String>,
    pub allowed_options: u32,
    pub required_options: u32,
    pub is_blocking: bool,
}

pub fn build_filtering_log_action(
    domain: &str,
    matched_rule: Option<&str>,
    is_blocked: bool,
) -> DnsFilteringLogAction {
    let clean = domain.trim_end_matches('.');
    if is_blocked {
        let mut templates = vec![format!("@@||{clean}^")];
        if let Some(rule) = matched_rule {
            templates.push(format!("{rule},badfilter"));
        }
        DnsFilteringLogAction {
            templates,
            allowed_options: RULE_GEN_IMPORTANT | RULE_GEN_DNSTYPE,
            required_options: 0,
            is_blocking: false,
        }
    } else {
        DnsFilteringLogAction {
            templates: vec![format!("||{clean}^")],
            allowed_options: RULE_GEN_IMPORTANT | RULE_GEN_DNSTYPE,
            required_options: 0,
            is_blocking: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthesizes_all_four_blocking_modes_for_adblock_and_hosts() {
        let req_a = DnsPacket::query(7, "tracker.example.", RR_TYPE_A, 1);
        let req_aaaa = DnsPacket::query(8, "tracker.example.", RR_TYPE_AAAA, 1);

        let refused = synthesize_blocked_response(
            &req_a,
            RuleKind::Adblock,
            &BlockingConfig {
                adblock_mode: BlockingMode::Refused,
                ..BlockingConfig::default()
            },
            1_700_000_000,
        );
        assert_eq!(refused.rcode, RCODE_REFUSED);
        assert!(refused.answer.is_empty());

        let nx = synthesize_blocked_response(
            &req_a,
            RuleKind::Adblock,
            &BlockingConfig {
                adblock_mode: BlockingMode::NxDomain,
                ..BlockingConfig::default()
            },
            1_700_000_000,
        );
        assert_eq!(nx.rcode, RCODE_NXDOMAIN);
        assert_eq!(nx.authority.len(), 1);
        assert_eq!(nx.authority[0].ttl, 900);

        let addr_v6 = synthesize_blocked_response(
            &req_aaaa,
            RuleKind::Adblock,
            &BlockingConfig {
                adblock_mode: BlockingMode::Address,
                custom_blocking_ipv6: Some(Ipv6Addr::LOCALHOST),
                blocked_response_ttl_sec: 120,
                ..BlockingConfig::default()
            },
            1_700_000_000,
        );
        assert_eq!(addr_v6.rcode, RCODE_NOERROR);
        assert_eq!(addr_v6.answer[0].ttl, 120);
        assert_eq!(addr_v6.answer[0].rdata, DnsRdata::Aaaa(Ipv6Addr::LOCALHOST));

        let unspec = synthesize_blocked_response(
            &req_a,
            RuleKind::Hosts,
            &BlockingConfig {
                hosts_mode: BlockingMode::UnspecifiedAddress,
                blocked_response_ttl_sec: 300,
                ..BlockingConfig::default()
            },
            1_700_000_000,
        );
        assert_eq!(unspec.answer[0].rdata, DnsRdata::A(Ipv4Addr::UNSPECIFIED));
        assert_eq!(unspec.answer[0].ttl, 300);
    }

    #[test]
    fn generates_dns_rule_with_dnstype_and_important() {
        let rule = generate_rule_with_options(
            "||ad.example^",
            "AAAA",
            RULE_GEN_IMPORTANT | RULE_GEN_DNSTYPE,
        );
        assert_eq!(rule, "||ad.example^$dnstype=AAAA,important");
    }

    #[test]
    fn cname_rewrite_trims_trailing_dot_and_prefers_important() {
        let rules = vec![
            DnsRewriteDirective {
                rcode: None,
                rr_type: Some(RR_TYPE_CNAME),
                value: Some("first.example.".into()),
                is_important: false,
            },
            DnsRewriteDirective {
                rcode: None,
                rr_type: Some(RR_TYPE_CNAME),
                value: Some("priority.example.".into()),
                is_important: true,
            },
        ];
        assert_eq!(
            select_dnsrewrite_directive(&rules).and_then(|r| r.cname_target()),
            Some("priority.example")
        );
    }
}

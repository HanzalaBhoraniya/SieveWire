//! SieveWire encrypted DNS proxy, response cache, DNS64, SVCB/HTTPS rewriter,
//! blocking synthesizer, and leak-protection firewall interfaces.

pub mod blocking;
pub mod cache;
pub mod dns64;
pub mod firewall;
pub mod stamp;
pub mod svcb;
pub mod upstreams;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ListenerProtocol {
    Udp = 0,
    Tcp = 1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum DnsProxyInitResult {
    ProxyNotSet = 0,
    EventLoopNotSet = 1,
    InvalidAddress = 2,
    EmptyProxy = 3,
    ProtocolError = 4,
    ListenerInitError = 5,
    InvalidIpv4 = 6,
    InvalidIpv6 = 7,
    UpstreamInitError = 8,
    FallbackFilterInitError = 9,
    FilterLoadError = 10,
    MemLimitReached = 11,
    NonUniqueFilterId = 12,
    Ok = 13,
}

pub use blocking::{
    build_filtering_log_action, generate_rule_with_options, select_dnsrewrite_directive,
    synthesize_blocked_response, BlockingConfig, BlockingMode, DnsBlockingReason,
    DnsFilteringLogAction, DnsRewriteDirective, RuleKind, RULE_GEN_DNSTYPE, RULE_GEN_IMPORTANT,
};
pub use cache::{
    make_cache_key, scrub_dnssec_rrs, CacheHit, DnsPacket, DnsQuestion, DnsRdata, DnsRecord,
    ResponseCache, SoaData, DNSSEC_SCRUB_RR_TYPES,
};
pub use dns64::{
    extract_prefix_from_aaaa, is_valid_pref64_len, synthesize_ipv4_embedded_ipv6_address,
    synthesize_ipv6_addr, Dns64Settings, Ipv6SynthError, IPV4_ONLY_ARPA, IPV4_ONLY_SENTINELS,
};
pub use firewall::{
    DnsFirewall, DnsFirewallRule, FirewallAction, FirewallError, MockDnsFirewall,
    WFP_WEIGHT_CIDR_PERMIT, WFP_WEIGHT_PORT53_BLOCK, WFP_WEIGHT_SELF_PERMIT,
};
pub use stamp::{
    DnsStamp, StampError, StampProto, PROP_DNSSEC, PROP_NO_FILTER, PROP_NO_LOG, SDNS_PREFIX,
};
pub use svcb::{
    encode_svc_params, parse_svc_params, rewrite_packet_svcb_https, rewrite_svc_params_wire,
    strip_h3_from_alpn, SvcbRewriteOptions, SvcbRewriteStats, SVC_PARAM_ALPN, SVC_PARAM_ECH,
    SVC_PARAM_IPV4_HINT, SVC_PARAM_IPV6_HINT,
};
pub use upstreams::{
    create_negative_soa_record, match_fallback_domain, race_upstreams, validate_fallback_pattern,
    BootstrapResolver, CryptoConstruction, DnsFallbackMode, DnscryptUpstream, DohUpstream,
    DoqUpstream, DotUpstream, FallbackPatternError, PlainUpstream, UpstreamError, UpstreamOptions,
    UpstreamTransport, DOH_H3_WIRE_ALPN, DOQ_ALPN, NEGATIVE_SOA_EXPIRE_SEC,
    NEGATIVE_SOA_MIN_TTL_SEC, NEGATIVE_SOA_MNAME, NEGATIVE_SOA_REFRESH_SEC,
};

//! Response cache with exact key normalization, optimistic refresh, LRU eviction,
//! and DNSSEC RR scrubbing.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

/// DNS RR type constants used across `sievewire-dns`.
pub const RR_TYPE_A: u16 = 1;
pub const RR_TYPE_CNAME: u16 = 5;
pub const RR_TYPE_SOA: u16 = 6;
pub const RR_TYPE_AAAA: u16 = 28;
pub const RR_TYPE_DS: u16 = 43;
pub const RR_TYPE_RRSIG: u16 = 46;
pub const RR_TYPE_NSEC: u16 = 47;
pub const RR_TYPE_DNSKEY: u16 = 48;
pub const RR_TYPE_NSEC3: u16 = 50;
pub const RR_TYPE_SVCB: u16 = 64;
pub const RR_TYPE_HTTPS: u16 = 65;

/// DNS RCODE constants.
pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_NXDOMAIN: u8 = 3;
pub const RCODE_REFUSED: u8 = 5;

/// Exact 5 DNSSEC RR types scrubbed from Answer/Authority when unrequested.
pub const DNSSEC_SCRUB_RR_TYPES: [u16; 5] = [
    RR_TYPE_DS,     // 43
    RR_TYPE_DNSKEY, // 48
    RR_TYPE_NSEC,   // 47
    RR_TYPE_NSEC3,  // 50
    RR_TYPE_RRSIG,  // 46
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsQuestion {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoaData {
    pub mname: String,
    pub rname: String,
    pub serial: u32,
    pub refresh: u32,
    pub retry: u32,
    pub expire: u32,
    pub minimum: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DnsRdata {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Cname(String),
    Soa(SoaData),
    Svcb {
        priority: u16,
        target: String,
        params_wire: Vec<u8>,
    },
    Https {
        priority: u16,
        target: String,
        params_wire: Vec<u8>,
    },
    Raw(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRecord {
    pub name: String,
    pub rr_type: u16,
    pub rr_class: u16,
    pub ttl: u32,
    pub rdata: DnsRdata,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DnsPacket {
    pub id: u16,
    pub is_response: bool,
    pub rcode: u8,
    pub truncated: bool,
    pub rd: bool,
    pub ad: bool,
    pub cd: bool,
    pub do_bit: bool,
    pub has_unsupported_ext: bool,
    pub questions: Vec<DnsQuestion>,
    pub answer: Vec<DnsRecord>,
    pub authority: Vec<DnsRecord>,
    pub additional: Vec<DnsRecord>,
}

impl DnsPacket {
    pub fn query(id: u16, name: impl Into<String>, qtype: u16, qclass: u16) -> Self {
        Self {
            id,
            rd: true,
            questions: vec![DnsQuestion {
                name: name.into(),
                qtype,
                qclass,
            }],
            ..Self::default()
        }
    }

    pub fn primary_question(&self) -> Option<&DnsQuestion> {
        self.questions.first()
    }
}

/// Format the exact response cache key:
/// `"{qtype}|{qclass}|{cd}{do}|<lowercase_qname>"`.
pub fn make_cache_key(qtype: u16, qclass: u16, cd: bool, do_bit: bool, qname: &str) -> String {
    let cd_ch = if cd { '1' } else { '0' };
    let do_ch = if do_bit { '1' } else { '0' };
    let normalized = if qname.is_empty() {
        ".".to_string()
    } else {
        qname.to_ascii_lowercase()
    };
    format!("{qtype}|{qclass}|{cd_ch}{do_ch}|{normalized}")
}

/// Strip all 5 DNSSEC RR types (`43, 48, 47, 50, 46`) from Answer and Authority sections,
/// preserving Answer RRs whose type directly matches `qtype`.
pub fn scrub_dnssec_rrs(pkt: &mut DnsPacket, qtype: u16) -> usize {
    let before = pkt.answer.len() + pkt.authority.len();
    pkt.answer
        .retain(|rr| rr.rr_type == qtype || !DNSSEC_SCRUB_RR_TYPES.contains(&rr.rr_type));
    pkt.authority
        .retain(|rr| !DNSSEC_SCRUB_RR_TYPES.contains(&rr.rr_type));
    before - (pkt.answer.len() + pkt.authority.len())
}

#[derive(Debug, Clone)]
struct CacheEntry {
    packet: DnsPacket,
    expiry_ns: i64,
    upstream_id: u64,
}

#[derive(Debug, Clone)]
pub struct CacheHit {
    pub packet: DnsPacket,
    pub upstream_id: u64,
    pub expired: bool,
    /// `true` when this stale hit should trigger a single-flight background refresh.
    pub should_spawn_refresh: bool,
    pub key: String,
}

#[derive(Debug)]
struct CacheInner {
    max_size: usize,
    optimistic: bool,
    clock_offset_ns: i64,
    entries: HashMap<String, CacheEntry>,
    /// Front = most recently used; back = least recently used.
    lru: VecDeque<String>,
    in_flight_refreshes: HashSet<String>,
}

impl CacheInner {
    fn move_to_front(&mut self, key: &str) {
        if let Some(pos) = self.lru.iter().position(|k| k == key) {
            self.lru.remove(pos);
        }
        self.lru.push_front(key.to_string());
    }

    fn remove_key(&mut self, key: &str) {
        self.entries.remove(key);
        if let Some(pos) = self.lru.iter().position(|k| k == key) {
            self.lru.remove(pos);
        }
        self.in_flight_refreshes.remove(key);
    }
}

/// Thread-safe LRU DNS response cache supporting optimistic refresh.
#[derive(Debug, Clone)]
pub struct ResponseCache {
    inner: Arc<Mutex<CacheInner>>,
}

impl ResponseCache {
    pub fn new(max_size: usize, optimistic: bool) -> Self {
        Self {
            inner: Arc::new(Mutex::new(CacheInner {
                max_size,
                optimistic,
                clock_offset_ns: 0,
                entries: HashMap::new(),
                lru: VecDeque::new(),
                in_flight_refreshes: HashSet::new(),
            })),
        }
    }

    pub fn set_clock_offset_ns(&self, offset_ns: i64) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.clock_offset_ns = offset_ns;
        }
    }

    pub fn len(&self) -> usize {
        self.inner.lock().map(|g| g.entries.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn mru_key(&self) -> Option<String> {
        self.inner.lock().ok().and_then(|g| g.lru.front().cloned())
    }

    /// Insert a response packet if eligible under strict cache rules.
    ///
    /// Returns `true` if stored, `false` if skipped.
    pub fn put(&self, req: &DnsPacket, resp: &DnsPacket, upstream_id: u64, now_ns: i64) -> bool {
        let Ok(mut guard) = self.inner.lock() else {
            return false;
        };
        if guard.max_size == 0 {
            return false;
        }
        if resp.truncated || resp.questions.len() != 1 || resp.rcode != RCODE_NOERROR {
            return false;
        }
        if resp.has_unsupported_ext || req.has_unsupported_ext {
            return false;
        }

        let Some(q) = resp.questions.first() else {
            return false;
        };
        let Some(req_q) = req.questions.first() else {
            return false;
        };
        if !q.name.eq_ignore_ascii_case(&req_q.name)
            || q.qtype != req_q.qtype
            || q.qclass != req_q.qclass
        {
            return false;
        }
        if q.qtype == RR_TYPE_A || q.qtype == RR_TYPE_AAAA {
            let has_match = resp.answer.iter().any(|rr| rr.rr_type == q.qtype);
            if !has_match {
                return false;
            }
        }

        let min_ttl = resp
            .answer
            .iter()
            .chain(resp.authority.iter())
            .chain(resp.additional.iter())
            .map(|rr| rr.ttl)
            .min()
            .unwrap_or(0);
        if min_ttl == 0 {
            return false;
        }

        let key = make_cache_key(q.qtype, q.qclass, req.cd, req.do_bit, &q.name);

        let mut cached_pkt = resp.clone();
        cached_pkt.id = 0;
        cached_pkt.questions.clear();
        cached_pkt.additional.clear();

        let expiry_ns = now_ns
            .saturating_add((min_ttl as i64).saturating_mul(1_000_000_000))
            .saturating_add(guard.clock_offset_ns);

        if !guard.entries.contains_key(&key) {
            while guard.entries.len() >= guard.max_size {
                if let Some(evicted) = guard.lru.pop_back() {
                    guard.entries.remove(&evicted);
                    guard.in_flight_refreshes.remove(&evicted);
                } else {
                    break;
                }
            }
        }

        guard.entries.insert(
            key.clone(),
            CacheEntry {
                packet: cached_pkt,
                expiry_ns,
                upstream_id,
            },
        );
        guard.move_to_front(&key);
        guard.in_flight_refreshes.remove(&key);
        true
    }

    /// Look up a cached response packet.
    ///
    /// On expiry with `optimistic = true`:
    /// - Moves the LRU node to front to prevent premature eviction during refresh
    /// - Rewrites all RR TTLs to `1`
    /// - Marks `expired = true` and `should_spawn_refresh = true` (single-flight)
    pub fn get(&self, req: &DnsPacket, now_ns: i64) -> Option<CacheHit> {
        let mut guard = self.inner.lock().ok()?;
        if guard.max_size == 0 || req.has_unsupported_ext {
            return None;
        }
        let q = req.questions.first()?;
        let key = make_cache_key(q.qtype, q.qclass, req.cd, req.do_bit, &q.name);

        let (entry_pkt, expiry_ns, upstream_id) = {
            let entry = guard.entries.get(&key)?;
            (entry.packet.clone(), entry.expiry_ns, entry.upstream_id)
        };

        let rem_ns = expiry_ns
            .saturating_sub(now_ns)
            .saturating_sub(guard.clock_offset_ns);
        let mut ttl = ceil_div_ns_to_sec(rem_ns);
        let mut expired = false;
        let mut should_spawn_refresh = false;

        if ttl < 1 {
            if !guard.optimistic {
                guard.remove_key(&key);
                return None;
            }
            // Move expired node to front while refreshing in background.
            guard.move_to_front(&key);
            ttl = 1;
            expired = true;
            should_spawn_refresh = guard.in_flight_refreshes.insert(key.clone());
        } else {
            guard.move_to_front(&key);
        }

        let mut pkt = entry_pkt;
        pkt.id = req.id;
        pkt.ad = false;
        pkt.rd = req.rd;
        pkt.is_response = true;
        pkt.questions = req.questions.clone();
        for rr in pkt
            .answer
            .iter_mut()
            .chain(pkt.authority.iter_mut())
            .chain(pkt.additional.iter_mut())
        {
            rr.ttl = ttl as u32;
        }

        Some(CacheHit {
            packet: pkt,
            upstream_id,
            expired,
            should_spawn_refresh,
            key,
        })
    }

    pub fn remove_by_key(&self, key: &str) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.remove_key(key);
        }
    }

    /// Complete an optimistic background refresh: stores fresh response or removes entry on error.
    pub fn finish_background_refresh(
        &self,
        key: &str,
        req: &DnsPacket,
        result: Result<(DnsPacket, u64), ()>,
        now_ns: i64,
    ) {
        match result {
            Ok((resp, upstream_id)) => {
                if !self.put(req, &resp, upstream_id, now_ns) {
                    self.remove_by_key(key);
                }
            }
            Err(()) => {
                self.remove_by_key(key);
            }
        }
    }
}

fn ceil_div_ns_to_sec(rem_ns: i64) -> i64 {
    if rem_ns <= 0 {
        return 0;
    }
    rem_ns.saturating_add(999_999_999) / 1_000_000_000
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_a_response(name: &str, ip: Ipv4Addr, ttl: u32) -> DnsPacket {
        DnsPacket {
            id: 0x1234,
            is_response: true,
            rcode: RCODE_NOERROR,
            questions: vec![DnsQuestion {
                name: name.into(),
                qtype: RR_TYPE_A,
                qclass: 1,
            }],
            answer: vec![DnsRecord {
                name: name.into(),
                rr_type: RR_TYPE_A,
                rr_class: 1,
                ttl,
                rdata: DnsRdata::A(ip),
            }],
            ..DnsPacket::default()
        }
    }

    #[test]
    fn cache_key_normalization_matches_spec() {
        assert_eq!(
            make_cache_key(28, 1, false, true, "Example.COM."),
            "28|1|01|example.com."
        );
        assert_eq!(make_cache_key(1, 1, true, false, "."), "1|1|10|.");
    }

    #[test]
    fn cache_skips_ineligible_responses() {
        let cache = ResponseCache::new(10, true);
        let req = DnsPacket::query(1, "example.org.", RR_TYPE_A, 1);

        let mut zero_ttl = make_a_response("example.org.", Ipv4Addr::new(192, 0, 2, 1), 0);
        assert!(!cache.put(&req, &zero_ttl, 1, 0));

        zero_ttl.answer[0].ttl = 60;
        zero_ttl.truncated = true;
        assert!(!cache.put(&req, &zero_ttl, 1, 0));

        zero_ttl.truncated = false;
        zero_ttl.rcode = RCODE_NXDOMAIN;
        assert!(!cache.put(&req, &zero_ttl, 1, 0));

        let cname_only = DnsPacket {
            is_response: true,
            rcode: RCODE_NOERROR,
            questions: req.questions.clone(),
            answer: vec![DnsRecord {
                name: "example.org.".into(),
                rr_type: RR_TYPE_CNAME,
                rr_class: 1,
                ttl: 60,
                rdata: DnsRdata::Cname("target.example.org.".into()),
            }],
            ..DnsPacket::default()
        };
        assert!(!cache.put(&req, &cname_only, 1, 0));
        assert!(cache.is_empty());
    }

    #[test]
    fn optimistic_cache_returns_ttl_1_promotes_lru_and_removes_on_fail() {
        let cache = ResponseCache::new(2, true);
        let req_a = DnsPacket::query(10, "a.example.", RR_TYPE_A, 1);
        let req_b = DnsPacket::query(11, "b.example.", RR_TYPE_A, 1);

        assert!(cache.put(
            &req_a,
            &make_a_response("a.example.", Ipv4Addr::new(192, 0, 2, 1), 1),
            1,
            0
        ));
        assert!(cache.put(
            &req_b,
            &make_a_response("b.example.", Ipv4Addr::new(192, 0, 2, 2), 60),
            2,
            0
        ));
        // MRU is currently b.example.
        assert_eq!(cache.mru_key().as_deref(), Some("1|1|00|b.example."));

        // Query a.example after expiry (1.5 s).
        let hit = cache.get(&req_a, 1_500_000_000).expect("optimistic hit");
        assert!(hit.expired);
        assert!(hit.should_spawn_refresh);
        assert_eq!(hit.packet.answer[0].ttl, 1);
        assert_eq!(hit.packet.id, 10);
        assert_eq!(cache.mru_key().as_deref(), Some("1|1|00|a.example."));

        // Second hit while refresh is in-flight does not duplicate spawn.
        let hit2 = cache.get(&req_a, 1_600_000_000).expect("second hit");
        assert!(!hit2.should_spawn_refresh);

        // Background failure deletes entry.
        cache.finish_background_refresh(&hit.key, &req_a, Err(()), 2_000_000_000);
        assert!(cache.get(&req_a, 2_000_000_000).is_none());
    }

    #[test]
    fn dnssec_scrubber_strips_five_types_except_direct_qtype() {
        let mut pkt = DnsPacket {
            is_response: true,
            answer: vec![
                DnsRecord {
                    name: "example.".into(),
                    rr_type: RR_TYPE_A,
                    rr_class: 1,
                    ttl: 60,
                    rdata: DnsRdata::A(Ipv4Addr::new(192, 0, 2, 9)),
                },
                DnsRecord {
                    name: "example.".into(),
                    rr_type: RR_TYPE_RRSIG,
                    rr_class: 1,
                    ttl: 60,
                    rdata: DnsRdata::Raw(vec![]),
                },
                DnsRecord {
                    name: "example.".into(),
                    rr_type: RR_TYPE_DNSKEY,
                    rr_class: 1,
                    ttl: 60,
                    rdata: DnsRdata::Raw(vec![]),
                },
            ],
            authority: vec![
                DnsRecord {
                    name: "example.".into(),
                    rr_type: RR_TYPE_NSEC,
                    rr_class: 1,
                    ttl: 60,
                    rdata: DnsRdata::Raw(vec![]),
                },
                DnsRecord {
                    name: "example.".into(),
                    rr_type: RR_TYPE_NSEC3,
                    rr_class: 1,
                    ttl: 60,
                    rdata: DnsRdata::Raw(vec![]),
                },
                DnsRecord {
                    name: "example.".into(),
                    rr_type: RR_TYPE_DS,
                    rr_class: 1,
                    ttl: 60,
                    rdata: DnsRdata::Raw(vec![]),
                },
            ],
            ..DnsPacket::default()
        };

        let removed = scrub_dnssec_rrs(&mut pkt, RR_TYPE_A);
        assert_eq!(removed, 5);
        assert_eq!(pkt.answer.len(), 1);
        assert_eq!(pkt.answer[0].rr_type, RR_TYPE_A);
        assert!(pkt.authority.is_empty());

        // Direct DNSKEY query retains DNSKEY in Answer while scrubbing RRSIG.
        let mut dnskey_pkt = DnsPacket {
            answer: vec![
                DnsRecord {
                    name: "example.".into(),
                    rr_type: RR_TYPE_DNSKEY,
                    rr_class: 1,
                    ttl: 60,
                    rdata: DnsRdata::Raw(vec![]),
                },
                DnsRecord {
                    name: "example.".into(),
                    rr_type: RR_TYPE_RRSIG,
                    rr_class: 1,
                    ttl: 60,
                    rdata: DnsRdata::Raw(vec![]),
                },
            ],
            ..DnsPacket::default()
        };
        assert_eq!(scrub_dnssec_rrs(&mut dnskey_pkt, RR_TYPE_DNSKEY), 1);
        assert_eq!(dnskey_pkt.answer.len(), 1);
        assert_eq!(dnskey_pkt.answer[0].rr_type, RR_TYPE_DNSKEY);
    }

    #[test]
    fn cache_rejects_mismatched_response_question() {
        let cache = ResponseCache::new(64, false);
        let req = DnsPacket {
            id: 1,
            questions: vec![DnsQuestion {
                name: "wanted.example.".into(),
                qtype: RR_TYPE_A,
                qclass: 1,
            }],
            ..DnsPacket::default()
        };
        let mismatched = DnsPacket {
            id: 1,
            is_response: true,
            questions: vec![DnsQuestion {
                name: "poison.example.".into(),
                qtype: RR_TYPE_A,
                qclass: 1,
            }],
            answer: vec![DnsRecord {
                name: "poison.example.".into(),
                rr_type: RR_TYPE_A,
                rr_class: 1,
                ttl: 60,
                rdata: DnsRdata::Raw(vec![192, 0, 2, 1]),
            }],
            ..DnsPacket::default()
        };
        assert!(!cache.put(&req, &mismatched, 1, 0));
        assert!(cache.get(&req, 0).is_none());
    }
}

//! URL/network rule parser and modular matcher (`specs/04` §4.1).
//!
//! Enforces:
//! - All 28 `RuleFlag` bits & 17 `RESULT_RULE_TYPE` slots (`UFRRID_NUMBER = 17`)
//! - Trusted-only modifier gate (`TRUSTED_ONLY_MASK = 0x0868_0020`)
//! - `$important` precedence & two-tier `$badfilter` cancellation (exact stripped + domain-decomposable)
//! - 5-char lowercase shortcut indexing with `djb2_xor_hash`
//! - `$redirect` / `$redirect-rule` resource registry lookup
//! - Clean-room pure-Rust matcher (no native C++ binding fragility).

use std::collections::{BTreeSet, HashMap};
use std::sync::RwLock;

use regex::Regex;
use thiserror::Error;
use url::Url;

/// All 28 `RuleFlag` bits matching `specs/04` §2.3.
pub mod rule_flag {
    pub const IS_CASE_SENSITIVE: u32 = 0x0000_001;
    pub const IS_WHITELIST_RULE: u32 = 0x0000_002;
    pub const IS_IMPORTANT_RULE: u32 = 0x0000_004;
    pub const IS_GENERICBLOCK_RULE: u32 = 0x0000_008;
    pub const IS_POPUP_RULE: u32 = 0x0000_010;
    pub const IS_REPLACE_RULE: u32 = 0x0000_020;
    pub const IS_GENERICHIDE_RULE: u32 = 0x0000_040;
    pub const IS_ELEMHIDE_RULE: u32 = 0x0000_080;
    pub const IS_JSINJECT_RULE: u32 = 0x0000_100;
    pub const IS_CONTENT_RULE: u32 = 0x0000_200;
    pub const IS_URLBLOCK_RULE: u32 = 0x0000_400;
    pub const IS_NETWORK_RULE: u32 = 0x0000_800;
    pub const IS_DOCUMENT_RULE: u32 = 0x0001_000;
    pub const IS_CSP_RULE: u32 = 0x0002_000;
    pub const IS_BADFILTER_RULE: u32 = 0x0004_000;
    pub const IS_EXTENSION_RULE: u32 = 0x0008_000;
    pub const IS_STEALTH_RULE: u32 = 0x0010_000;
    pub const IS_COOKIE_RULE: u32 = 0x0020_000;
    pub const IS_REDIRECT_RULE: u32 = 0x0040_000;
    pub const IS_REMOVEPARAM_RULE: u32 = 0x0080_000;
    pub const IS_SPECIFICHIDE_RULE: u32 = 0x0100_000;
    pub const IS_REMOVEHEADER_RULE: u32 = 0x0200_000;
    pub const IS_HLS_RULE: u32 = 0x0400_000;
    pub const IS_JSONPRUNE_RULE: u32 = 0x0800_000;
    pub const IS_PERMISSIONS_RULE: u32 = 0x1000_000;
    pub const IS_REFERRERPOLICY_RULE: u32 = 0x2000_000;
    pub const IS_XMLPRUNE_RULE: u32 = 0x4000_000;
    pub const IS_URLTRANSFORM_RULE: u32 = 0x8000_000;

    /// Trusted-filter-only modifier mask (`$replace`, `$removeparam`, `$removeheader`, `$hls`, `$urltransform`).
    pub const TRUSTED_ONLY_MASK: u32 =
        IS_REPLACE_RULE | IS_REMOVEPARAM_RULE | IS_REMOVEHEADER_RULE | IS_HLS_RULE | IS_URLTRANSFORM_RULE;

    /// `pf_is_filtered` document-allowlist mask (`0x8780`).
    pub const IS_FILTERED_MASK: u32 =
        IS_ELEMHIDE_RULE | IS_JSINJECT_RULE | IS_CONTENT_RULE | IS_URLBLOCK_RULE | IS_EXTENSION_RULE;

    /// Document/subdocument-only modifier mask (`0x1086c8`).
    pub const DOC_ONLY_MASK: u32 = IS_GENERICBLOCK_RULE
        | IS_GENERICHIDE_RULE
        | IS_ELEMHIDE_RULE
        | IS_CONTENT_RULE
        | IS_URLBLOCK_RULE
        | IS_EXTENSION_RULE
        | IS_SPECIFICHIDE_RULE;

    /// Referrer-domain fallback mask (`0x10a2000`).
    pub const REFERRER_FALLBACK_MASK: u32 =
        IS_CSP_RULE | IS_COOKIE_RULE | IS_REMOVEPARAM_RULE | IS_PERMISSIONS_RULE;
}

/// Request resource type bitmask (`specs/04` §2.3).
pub mod request_type {
    pub const ANY: u32 = 0x000;
    pub const OTHER: u32 = 0x001;
    pub const IMAGE: u32 = 0x002;
    pub const SCRIPT: u32 = 0x004;
    pub const STYLESHEET: u32 = 0x008;
    pub const OBJECT: u32 = 0x010;
    pub const XMLHTTPREQUEST: u32 = 0x020;
    pub const MEDIA: u32 = 0x040;
    pub const FONT: u32 = 0x080;
    pub const DOCUMENT: u32 = 0x100;
    pub const WEBSOCKET: u32 = 0x200;
    pub const PING: u32 = 0x400;
    pub const SUBDOCUMENT: u32 = 0x800;

    /// Document or subdocument mask (`0x900`).
    pub const DOC_OR_SUBDOC: u32 = DOCUMENT | SUBDOCUMENT;
    /// Document, subdocument, or script mask (`0x904`).
    pub const DOC_SUBDOC_OR_SCRIPT: u32 = DOCUMENT | SUBDOCUMENT | SCRIPT;
}

/// `RESULT_RULE_TYPE` (`17` slots = `UFRRID_NUMBER = 17`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(usize)]
pub enum ResultRuleType {
    Basic = 0,
    BasicReferrer = 1,
    BasicContent = 2,
    Replace = 3,
    Csp = 4,
    Cookie = 5,
    Stealth = 6,
    Badfilter = 7,
    Removeparam = 8,
    Removeheader = 9,
    Hls = 10,
    Jsonprune = 11,
    Permissions = 12,
    Referrerpolicy = 13,
    Extension = 14,
    Xmlprune = 15,
    Urltransform = 16,
}

pub const RESULT_RULE_TYPE_COUNT: usize = 17;

/// Return status of `UrlMatcher::match_request`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchStatus {
    Blocked,
    Whitelisted,
    NotFound,
}

/// Errors produced when parsing or adding a network rule.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum RuleError {
    #[error("Empty or comment rule")]
    IgnoredRule,
    #[error("Untrusted filter cannot use trusted-only modifier (mask 0x08680020)")]
    TrustedModifierRequired,
    #[error("Modifier '{0}' is whitelist-only (requires @@ prefix)")]
    WhitelistOnly(&'static str),
    #[error("Duplicate or mixed modifier '{0}'")]
    DuplicateModifier(&'static str),
    #[error("$method value must be lowercase ASCII: '{0}'")]
    UppercaseMethod(String),
    #[error("Invalid $denyallow/$to domain '{0}'")]
    InvalidDenyAllow(String),
    #[error("Invalid regex pattern: {0}")]
    InvalidRegex(String),
    #[error("Unknown modifier '{0}'")]
    UnknownModifier(String),
    #[error("Missing redirect resource '{0}'")]
    MissingRedirectResource(String),
}

/// Registry entry returned for `$redirect` / `$redirect-rule` lookups.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedirectResource {
    pub content_type: String,
    pub body: String,
    pub is_base64: bool,
}

/// Built-in open-source redirect resource registry (empty stubs / 1×1 transparent GIF).
#[derive(Debug, Default)]
pub struct RedirectRegistry {
    entries: HashMap<String, RedirectResource>,
}

impl RedirectRegistry {
    pub fn with_defaults() -> Self {
        let mut reg = Self::default();
        reg.register(
            "noopjs",
            RedirectResource {
                content_type: "application/javascript".to_string(),
                body: "(function(){})();".to_string(),
                is_base64: false,
            },
        );
        reg.register(
            "noopcss",
            RedirectResource {
                content_type: "text/css".to_string(),
                body: "".to_string(),
                is_base64: false,
            },
        );
        reg.register(
            "nooptext",
            RedirectResource {
                content_type: "text/plain".to_string(),
                body: "".to_string(),
                is_base64: false,
            },
        );
        reg.register(
            "1x1-transparent.gif",
            RedirectResource {
                content_type: "image/gif".to_string(),
                body: "R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7".to_string(),
                is_base64: true,
            },
        );
        reg.register(
            "2x2-transparent.png",
            RedirectResource {
                content_type: "image/png".to_string(),
                body: "iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAQAAADYv8WvAAAADklEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==".to_string(),
                is_base64: true,
            },
        );
        reg
    }

    pub fn register(&mut self, name: impl Into<String>, resource: RedirectResource) {
        self.entries.insert(name.into(), resource);
    }

    pub fn lookup(&self, key: &str) -> Option<&RedirectResource> {
        self.entries.get(key)
    }
}

/// Verified `djb2_xor_hash` (`specs/04` §3.1).
pub fn djb2_xor_hash(bytes: &[u8]) -> u32 {
    let mut h: u32 = 0x1505;
    for &b in bytes {
        let signed = (b as i8) as i32 as u32;
        h = h.wrapping_mul(0x21) ^ signed;
    }
    h
}

#[derive(Debug, Clone)]
enum PatternKind {
    Any,
    Wildcard(String),
    DomainAnchor(String),
    ExactAnchor(String),
    Regex(Regex),
}

/// Parsed URL/network filtering rule.
#[derive(Debug, Clone)]
pub struct ParsedRule {
    pub id: u64,
    pub filter_id: i32,
    pub raw_text: String,
    pub stripped_badfilter_text: String,
    pub decomposable_key: String,
    pub flags: u32,
    pub req_include: u32,
    pub req_exclude: u32,
    pub third_party: Option<bool>,
    pub from_include: BTreeSet<String>,
    pub from_exclude: BTreeSet<String>,
    pub to_include: BTreeSet<String>,
    pub methods: BTreeSet<String>,
    pattern: PatternKind,
    pub shortcut: Option<String>,
    pub redirect_key: Option<String>,
    pub modifier_values: HashMap<String, String>,
}

impl ParsedRule {
    pub fn is_whitelist(&self) -> bool {
        self.flags & rule_flag::IS_WHITELIST_RULE != 0
    }

    pub fn is_important(&self) -> bool {
        self.flags & rule_flag::IS_IMPORTANT_RULE != 0
    }

    pub fn is_badfilter(&self) -> bool {
        self.flags & rule_flag::IS_BADFILTER_RULE != 0
    }

    /// Classifies this rule into its primary `RESULT_RULE_TYPE` slot.
    pub fn result_slot(&self) -> ResultRuleType {
        let f = self.flags;
        if f & rule_flag::IS_BADFILTER_RULE != 0 {
            ResultRuleType::Badfilter
        } else if f & rule_flag::IS_REPLACE_RULE != 0 {
            ResultRuleType::Replace
        } else if f & rule_flag::IS_CSP_RULE != 0 {
            ResultRuleType::Csp
        } else if f & rule_flag::IS_COOKIE_RULE != 0 {
            ResultRuleType::Cookie
        } else if f & rule_flag::IS_STEALTH_RULE != 0 {
            ResultRuleType::Stealth
        } else if f & rule_flag::IS_REMOVEPARAM_RULE != 0 {
            ResultRuleType::Removeparam
        } else if f & rule_flag::IS_REMOVEHEADER_RULE != 0 {
            ResultRuleType::Removeheader
        } else if f & rule_flag::IS_HLS_RULE != 0 {
            ResultRuleType::Hls
        } else if f & rule_flag::IS_JSONPRUNE_RULE != 0 {
            ResultRuleType::Jsonprune
        } else if f & rule_flag::IS_PERMISSIONS_RULE != 0 {
            ResultRuleType::Permissions
        } else if f & rule_flag::IS_REFERRERPOLICY_RULE != 0 {
            ResultRuleType::Referrerpolicy
        } else if f & rule_flag::IS_EXTENSION_RULE != 0 {
            ResultRuleType::Extension
        } else if f & rule_flag::IS_XMLPRUNE_RULE != 0 {
            ResultRuleType::Xmlprune
        } else if f & rule_flag::IS_URLTRANSFORM_RULE != 0 {
            ResultRuleType::Urltransform
        } else if f & rule_flag::IS_CONTENT_RULE != 0 {
            ResultRuleType::BasicContent
        } else {
            ResultRuleType::Basic
        }
    }
}

/// Incoming network request context evaluated by `UrlMatcher`.
#[derive(Debug, Clone)]
pub struct MatchRequest<'a> {
    pub url: &'a str,
    pub referrer: Option<&'a str>,
    pub method: &'a str,
    pub req_type: u32,
}

/// Partitioned 17-slot match output mirroring `urlfilter_result_t`.
#[derive(Debug, Clone)]
pub struct MatchResult {
    pub status: MatchStatus,
    pub slots: Vec<Vec<ParsedRule>>,
    pub redirect: Option<RedirectResource>,
}

impl MatchResult {
    fn empty() -> Self {
        Self {
            status: MatchStatus::NotFound,
            slots: vec![Vec::new(); RESULT_RULE_TYPE_COUNT],
            redirect: None,
        }
    }

    pub fn slot(&self, slot: ResultRuleType) -> &[ParsedRule] {
        &self.slots[slot as usize]
    }

    pub fn winning_basic_rule(&self) -> Option<&ParsedRule> {
        let basic = &self.slots[ResultRuleType::Basic as usize];
        // $important whitelist > $important blacklist > normal whitelist > normal blacklist
        basic
            .iter()
            .find(|r| r.is_whitelist() && r.is_important())
            .or_else(|| basic.iter().find(|r| !r.is_whitelist() && r.is_important()))
            .or_else(|| basic.iter().find(|r| r.is_whitelist()))
            .or_else(|| basic.first())
    }
}

/// Thread-safe modular URL/network matcher with 5-char shortcut indexing & 2-tier `$badfilter`.
pub struct UrlMatcher {
    inner: RwLock<MatcherState>,
    redirects: RedirectRegistry,
}

#[derive(Default)]
struct MatcherState {
    next_id: u64,
    rules: HashMap<u64, ParsedRule>,
    by_raw_text: HashMap<String, u64>,
    by_shortcut: HashMap<u32, Vec<u64>>,
    leftovers: Vec<u64>,
    badfilter_exact: HashMap<String, Vec<u64>>,
    badfilter_decomposable: HashMap<String, Vec<u64>>,
}

impl Default for UrlMatcher {
    fn default() -> Self {
        Self::new(RedirectRegistry::with_defaults())
    }
}

impl UrlMatcher {
    pub fn new(redirects: RedirectRegistry) -> Self {
        Self {
            inner: RwLock::new(MatcherState::default()),
            redirects,
        }
    }

    /// Parses and adds a rule into the matcher, enforcing trusted-only modifier checks.
    pub fn add_rule(
        &self,
        raw_text: &str,
        filter_id: i32,
        is_trusted: bool,
    ) -> Result<u64, RuleError> {
        let mut parsed = parse_rule(raw_text, filter_id, is_trusted)?;
        if let Some(ref key) = parsed.redirect_key {
            if self.redirects.lookup(key).is_none() {
                return Err(RuleError::MissingRedirectResource(key.clone()));
            }
        }

        let mut st = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if let Some(&existing_id) = st.by_raw_text.get(&parsed.raw_text) {
            return Ok(existing_id);
        }
        st.next_id += 1;
        let id = st.next_id;
        parsed.id = id;

        if parsed.is_badfilter() {
            st.badfilter_exact
                .entry(parsed.stripped_badfilter_text.clone())
                .or_default()
                .push(id);
            if !parsed.from_include.is_empty() || !parsed.from_exclude.is_empty() {
                st.badfilter_decomposable
                    .entry(parsed.decomposable_key.clone())
                    .or_default()
                    .push(id);
            }
        } else if let Some(ref sc) = parsed.shortcut {
            let h = djb2_xor_hash(sc.as_bytes());
            st.by_shortcut.entry(h).or_default().push(id);
        } else {
            st.leftovers.push(id);
        }

        st.by_raw_text.insert(parsed.raw_text.clone(), id);
        st.rules.insert(id, parsed);
        Ok(id)
    }

    /// Removes a previously added rule by exact text.
    pub fn clear_rule(&self, raw_text: &str) -> bool {
        let mut st = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let Some(id) = st.by_raw_text.remove(raw_text) else {
            return false;
        };
        let Some(removed) = st.rules.remove(&id) else {
            return false;
        };
        if removed.is_badfilter() {
            if let Some(bucket) = st.badfilter_exact.get_mut(&removed.stripped_badfilter_text) {
                bucket.retain(|x| *x != id);
            }
            if let Some(bucket) = st.badfilter_decomposable.get_mut(&removed.decomposable_key) {
                bucket.retain(|x| *x != id);
            }
        } else if let Some(ref sc) = removed.shortcut {
            let h = djb2_xor_hash(sc.as_bytes());
            if let Some(bucket) = st.by_shortcut.get_mut(&h) {
                bucket.retain(|x| *x != id);
            }
        } else {
            st.leftovers.retain(|x| *x != id);
        }
        true
    }

    /// Matches a request and returns all non-`$badfilter`-cancelled rules partitioned into 17 slots.
    pub fn match_request(&self, req: &MatchRequest<'_>) -> MatchResult {
        let st = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let url_lower = req.url.to_ascii_lowercase();
        let host = extract_host(req.url).unwrap_or_default();
        let ref_host = req.referrer.and_then(extract_host);
        let is_third_party = ref_host
            .as_deref()
            .map(|rh| !same_registrable_domain(&host, rh))
            .unwrap_or(false);

        let mut candidate_ids: Vec<u64> = Vec::new();
        let bytes = url_lower.as_bytes();
        if bytes.len() >= 5 {
            let mut seen_hashes = BTreeSet::new();
            for pos in 0..=(bytes.len() - 5) {
                let h = djb2_xor_hash(&bytes[pos..pos + 5]);
                if seen_hashes.insert(h) {
                    if let Some(bucket) = st.by_shortcut.get(&h) {
                        candidate_ids.extend_from_slice(bucket);
                    }
                }
            }
        }
        candidate_ids.extend_from_slice(&st.leftovers);
        candidate_ids.sort_unstable();
        candidate_ids.dedup();

        let mut result = MatchResult::empty();
        for id in candidate_ids {
            let Some(rule) = st.rules.get(&id) else {
                continue;
            };
            if !rule_matches(rule, req, &url_lower, &host, ref_host.as_deref(), is_third_party) {
                continue;
            }
            if is_disabled_by_badfilter(&st, rule, ref_host.as_deref().unwrap_or(&host)) {
                continue;
            }
            let slot = rule.result_slot();
            result.slots[slot as usize].push(rule.clone());
        }

        // Determine final status honoring $important & whitelist precedence
        let winner = result.winning_basic_rule().cloned();
        if let Some(winner) = winner {
            if winner.is_whitelist() {
                result.status = MatchStatus::Whitelisted;
            } else {
                result.status = MatchStatus::Blocked;
                if let Some(ref rk) = winner.redirect_key {
                    result.redirect = self.redirects.lookup(rk).cloned();
                }
            }
        }

        result
    }

    /// Checks whether a host is actively filtered (not disabled by `@@||host^$document`).
    pub fn is_host_filtered(&self, url: &str) -> bool {
        let req = MatchRequest {
            url,
            referrer: Some(url),
            method: "get",
            req_type: request_type::DOCUMENT,
        };
        let res = self.match_request(&req);
        !res.slots[ResultRuleType::Basic as usize]
            .iter()
            .any(|r| r.is_whitelist() && (r.flags & (rule_flag::IS_FILTERED_MASK | rule_flag::IS_DOCUMENT_RULE)) != 0)
    }
}

fn is_disabled_by_badfilter(st: &MatcherState, rule: &ParsedRule, context_domain: &str) -> bool {
    // Tier 1: exact stripped text match
    if let Some(ids) = st.badfilter_exact.get(&rule.stripped_badfilter_text) {
        if ids.iter().any(|id| st.rules.contains_key(id)) {
            return true;
        }
    }
    // Tier 2: domain-decomposable match (domain order independent)
    if let Some(ids) = st.badfilter_decomposable.get(&rule.decomposable_key) {
        for id in ids {
            if let Some(bf) = st.rules.get(id) {
                if bf.from_include == rule.from_include && bf.from_exclude == rule.from_exclude {
                    return true;
                }
                if match_domain_set(&bf.from_include, &bf.from_exclude, context_domain)
                    && match_domain_set(&rule.from_include, &rule.from_exclude, context_domain)
                {
                    return true;
                }
            }
        }
    }
    false
}

fn rule_matches(
    rule: &ParsedRule,
    req: &MatchRequest<'_>,
    url_lower: &str,
    host: &str,
    ref_host: Option<&str>,
    is_third_party: bool,
) -> bool {
    // Party check
    if let Some(req_3p) = rule.third_party {
        if req_3p != is_third_party {
            return false;
        }
    }

    // Request type constraints
    if req.req_type != request_type::ANY {
        if (rule.flags & rule_flag::DOC_ONLY_MASK) != 0
            && (req.req_type & request_type::DOC_OR_SUBDOC) == 0
        {
            return false;
        }
        if (rule.flags & rule_flag::IS_JSINJECT_RULE) != 0
            && (req.req_type & request_type::DOC_SUBDOC_OR_SCRIPT) == 0
        {
            return false;
        }
        if rule.req_include != 0 && (req.req_type & rule.req_include) == 0 {
            return false;
        }
        if rule.req_exclude != 0 && (req.req_type & rule.req_exclude) != 0 {
            return false;
        }
    }

    // Source domain check ($domain= / $from=)
    let src_domain = ref_host.unwrap_or(host);
    if !match_domain_set(&rule.from_include, &rule.from_exclude, src_domain) {
        if (rule.flags & rule_flag::REFERRER_FALLBACK_MASK) == 0
            || !match_domain_set(&rule.from_include, &rule.from_exclude, host)
        {
            return false;
        }
    }

    // Target domain exemptions ($denyallow= / $to=): listed hosts are EXEMPT from this rule
    if !rule.to_include.is_empty() && rule.to_include.iter().any(|d| host_matches(host, d)) {
        return false;
    }

    // HTTP method check
    if !rule.methods.is_empty() {
        let method_l = req.method.to_ascii_lowercase();
        if !rule.methods.contains(&method_l) {
            return false;
        }
    }

    // Pattern match
    let target = if rule.flags & rule_flag::IS_CASE_SENSITIVE != 0 {
        req.url
    } else {
        url_lower
    };

    match &rule.pattern {
        PatternKind::Any => true,
        PatternKind::Wildcard(p) => wildcard_match(p, target),
        PatternKind::DomainAnchor(p) => match_domain_anchor(p, host, target),
        PatternKind::ExactAnchor(p) => target.starts_with(p),
        PatternKind::Regex(re) => re.is_match(req.url),
    }
}

fn match_domain_set(include: &BTreeSet<String>, exclude: &BTreeSet<String>, host: &str) -> bool {
    if exclude.iter().any(|d| host_matches(host, d)) {
        return false;
    }
    if include.is_empty() {
        return true;
    }
    include.iter().any(|d| host_matches(host, d))
}

fn host_matches(host: &str, domain: &str) -> bool {
    if host == domain {
        return true;
    }
    host.ends_with(domain)
        && host
            .as_bytes()
            .get(host.len().saturating_sub(domain.len() + 1))
            == Some(&b'.')
}

fn same_registrable_domain(a: &str, b: &str) -> bool {
    fn base(h: &str) -> &str {
        let parts: Vec<&str> = h.split('.').collect();
        if parts.len() >= 2 {
            let start = h.len() - parts[parts.len() - 1].len() - parts[parts.len() - 2].len() - 1;
            &h[start..]
        } else {
            h
        }
    }
    base(a) == base(b)
}

fn extract_host(raw: &str) -> Option<String> {
    Url::parse(raw)
        .ok()?
        .host_str()
        .map(|h| h.to_ascii_lowercase())
}

fn match_domain_anchor(pattern: &str, host: &str, full_url: &str) -> bool {
    // Strip leading domain part up to separator `^` or `/`
    let mut end = pattern.len();
    for (i, ch) in pattern.char_indices() {
        if ch == '^' || ch == '/' || ch == '?' || ch == '*' {
            end = i;
            break;
        }
    }
    let dom = &pattern[..end];
    if !dom.is_empty() && !dom.contains('*') && !host_matches(host, dom) {
        return false;
    }
    if end == pattern.len() {
        return true;
    }
    let rest = &pattern[end..];
    if rest == "^" {
        return true;
    }
    if let Some(pos) = full_url.find(dom) {
        let after = &full_url[pos + dom.len()..];
        wildcard_match_anchored(rest, after)
    } else {
        false
    }
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    let mut idx = 0;
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        let found = find_with_separator(&text[idx..], part, i == 0 && pattern.starts_with('^'));
        match found {
            Some((offset, len)) => idx += offset + len,
            None => return false,
        }
    }
    true
}

fn wildcard_match_anchored(pattern: &str, text: &str) -> bool {
    if pattern.starts_with('^') {
        let valid_sep = text.is_empty()
            || matches!(
                text.as_bytes()[0],
                b'/' | b':' | b'?' | b'=' | b'&' | b'#' | b';'
            );
        if !valid_sep {
            return false;
        }
        let rest = &pattern[1..];
        if rest.is_empty() {
            return true;
        }
        return wildcard_match(rest, text);
    }
    let trimmed = pattern.trim_start_matches('*');
    if pattern.starts_with('*') {
        wildcard_match(trimmed, text)
    } else if let Some(first_star) = pattern.find('*') {
        let prefix = &pattern[..first_star];
        if !text.starts_with(prefix) {
            return false;
        }
        wildcard_match(&pattern[first_star + 1..], &text[prefix.len()..])
    } else {
        text.starts_with(pattern)
    }
}

fn find_with_separator(haystack: &str, needle: &str, _strict: bool) -> Option<(usize, usize)> {
    if !needle.contains('^') {
        return haystack.find(needle).map(|pos| (pos, needle.len()));
    }
    let hay = haystack.as_bytes();
    let segs: Vec<&[u8]> = needle.split('^').map(str::as_bytes).collect();
    for pos in 0..=hay.len() {
        let mut cursor = pos;
        let mut matched = true;
        for (i, seg) in segs.iter().enumerate() {
            if !seg.is_empty() {
                if !hay[cursor..].starts_with(seg) {
                    matched = false;
                    break;
                }
                cursor += seg.len();
            }
            if i + 1 < segs.len() {
                let is_sep = cursor == hay.len()
                    || matches!(
                        hay[cursor],
                        b'/' | b':' | b'?' | b'=' | b'&' | b'#' | b';'
                    );
                if !is_sep {
                    matched = false;
                    break;
                }
                if cursor < hay.len() {
                    cursor += 1;
                }
            }
        }
        if matched {
            return Some((pos, cursor - pos));
        }
    }
    None
}

fn extract_shortcut(pattern: &str) -> Option<String> {
    let mut run = String::new();
    for ch in pattern.chars() {
        if ch.is_ascii_alphanumeric() || ch == '.' || ch == '-' || ch == '_' {
            run.push(ch.to_ascii_lowercase());
            if run.len() == 5 {
                return Some(run);
            }
        } else {
            run.clear();
        }
    }
    None
}

/// Parses an AdBlock/uBO network rule into `ParsedRule` enforcing all spec constraints.
pub fn parse_rule(raw_text: &str, filter_id: i32, is_trusted: bool) -> Result<ParsedRule, RuleError> {
    let trimmed = raw_text.trim();
    if trimmed.is_empty() || trimmed.starts_with('!') || trimmed.starts_with("# ") {
        return Err(RuleError::IgnoredRule);
    }

    let mut flags = rule_flag::IS_NETWORK_RULE;
    let body = if let Some(rest) = trimmed.strip_prefix("@@") {
        flags |= rule_flag::IS_WHITELIST_RULE;
        rest
    } else {
        trimmed
    };

    let (pattern_str, opts_str) = split_rule_options(body);
    let mut req_include = 0u32;
    let mut req_exclude = 0u32;
    let mut third_party = None;
    let mut from_include = BTreeSet::new();
    let mut from_exclude = BTreeSet::new();
    let mut to_include = BTreeSet::new();
    let mut methods = BTreeSet::new();
    let mut redirect_key = None;
    let mut modifier_values = HashMap::new();
    let mut seen_from = false;
    let mut seen_to = false;
    let mut non_domain_opts = Vec::new();

    if let Some(opts) = opts_str {
        for raw_opt in split_options_list(opts) {
            let opt = raw_opt.trim();
            if opt.is_empty() {
                continue;
            }
            let (negated, rest) = match opt.strip_prefix('~') {
                Some(r) => (true, r),
                None => (false, opt),
            };
            let (name, val) = match rest.split_once('=') {
                Some((n, v)) => (n.trim(), Some(v.trim())),
                None => (rest.trim(), None),
            };
            let name_l = name.to_ascii_lowercase();

            match name_l.as_str() {
                "domain" | "from" => {
                    if seen_from {
                        return Err(RuleError::DuplicateModifier("domain/from"));
                    }
                    seen_from = true;
                    let list = val.ok_or(RuleError::DuplicateModifier("domain/from"))?;
                    for d in list.split('|').map(str::trim).filter(|d| !d.is_empty()) {
                        if let Some(exc) = d.strip_prefix('~') {
                            from_exclude.insert(exc.to_ascii_lowercase());
                        } else {
                            from_include.insert(d.to_ascii_lowercase());
                        }
                    }
                    continue;
                }
                "denyallow" | "to" => {
                    if seen_to {
                        return Err(RuleError::DuplicateModifier("denyallow/to"));
                    }
                    seen_to = true;
                    let list = val.ok_or_else(|| RuleError::InvalidDenyAllow(String::new()))?;
                    for d in list.split('|').map(str::trim).filter(|d| !d.is_empty()) {
                        if d.starts_with('~') || d.contains('*') || d.starts_with('/') {
                            return Err(RuleError::InvalidDenyAllow(d.to_string()));
                        }
                        to_include.insert(d.to_ascii_lowercase());
                    }
                }
                "important" => flags |= rule_flag::IS_IMPORTANT_RULE,
                "badfilter" => {
                    if !negated {
                        flags |= rule_flag::IS_BADFILTER_RULE;
                    }
                    continue;
                }
                "match-case" => {
                    if !negated {
                        flags |= rule_flag::IS_CASE_SENSITIVE;
                    }
                }
                "third-party" | "3p" => third_party = Some(!negated),
                "first-party" | "1p" | "strict-first-party" | "strict1p" => {
                    third_party = Some(negated)
                }
                "strict-third-party" | "strict3p" => third_party = Some(!negated),
                "document" | "doc" => {
                    flags |= rule_flag::IS_DOCUMENT_RULE;
                    apply_req_type(&mut req_include, &mut req_exclude, negated, request_type::DOCUMENT);
                }
                "subdocument" | "frame" => {
                    apply_req_type(&mut req_include, &mut req_exclude, negated, request_type::SUBDOCUMENT);
                }
                "script" => {
                    apply_req_type(&mut req_include, &mut req_exclude, negated, request_type::SCRIPT);
                }
                "stylesheet" | "css" => {
                    apply_req_type(&mut req_include, &mut req_exclude, negated, request_type::STYLESHEET);
                }
                "image" => {
                    apply_req_type(&mut req_include, &mut req_exclude, negated, request_type::IMAGE);
                }
                "xmlhttprequest" | "xhr" => {
                    apply_req_type(&mut req_include, &mut req_exclude, negated, request_type::XMLHTTPREQUEST);
                }
                "object" => {
                    apply_req_type(&mut req_include, &mut req_exclude, negated, request_type::OBJECT);
                }
                "media" => {
                    apply_req_type(&mut req_include, &mut req_exclude, negated, request_type::MEDIA);
                }
                "font" => {
                    apply_req_type(&mut req_include, &mut req_exclude, negated, request_type::FONT);
                }
                "websocket" => {
                    apply_req_type(&mut req_include, &mut req_exclude, negated, request_type::WEBSOCKET);
                }
                "ping" => {
                    apply_req_type(&mut req_include, &mut req_exclude, negated, request_type::PING);
                }
                "other" => {
                    apply_req_type(&mut req_include, &mut req_exclude, negated, request_type::OTHER);
                }
                "genericblock" => flags |= rule_flag::IS_GENERICBLOCK_RULE,
                "generichide" | "ghide" => flags |= rule_flag::IS_GENERICHIDE_RULE,
                "specifichide" | "shide" => flags |= rule_flag::IS_SPECIFICHIDE_RULE,
                "elemhide" | "ehide" => flags |= rule_flag::IS_ELEMHIDE_RULE,
                "jsinject" => flags |= rule_flag::IS_JSINJECT_RULE,
                "content" => flags |= rule_flag::IS_CONTENT_RULE,
                "urlblock" => flags |= rule_flag::IS_URLBLOCK_RULE,
                "popup" | "popunder" => flags |= rule_flag::IS_POPUP_RULE,
                "replace" => {
                    flags |= rule_flag::IS_REPLACE_RULE;
                    if let Some(v) = val {
                        modifier_values.insert("replace".to_string(), v.to_string());
                    }
                }
                "removeparam" | "queryprune" => {
                    flags |= rule_flag::IS_REMOVEPARAM_RULE;
                    if let Some(v) = val {
                        modifier_values.insert("removeparam".to_string(), v.to_string());
                    }
                }
                "removeheader" => {
                    flags |= rule_flag::IS_REMOVEHEADER_RULE;
                    if let Some(v) = val {
                        modifier_values.insert("removeheader".to_string(), v.to_string());
                    }
                }
                "hls" => {
                    flags |= rule_flag::IS_HLS_RULE;
                    if let Some(v) = val {
                        modifier_values.insert("hls".to_string(), v.to_string());
                    }
                }
                "urltransform" => {
                    flags |= rule_flag::IS_URLTRANSFORM_RULE;
                    if let Some(v) = val {
                        modifier_values.insert("urltransform".to_string(), v.to_string());
                    }
                }
                "jsonprune" => {
                    flags |= rule_flag::IS_JSONPRUNE_RULE;
                    if let Some(v) = val {
                        modifier_values.insert("jsonprune".to_string(), v.to_string());
                    }
                }
                "xmlprune" => {
                    flags |= rule_flag::IS_XMLPRUNE_RULE;
                    if let Some(v) = val {
                        modifier_values.insert("xmlprune".to_string(), v.to_string());
                    }
                }
                "cookie" => {
                    flags |= rule_flag::IS_COOKIE_RULE;
                    if let Some(v) = val {
                        modifier_values.insert("cookie".to_string(), v.to_string());
                    }
                }
                "csp" => {
                    if val.is_none() && (flags & rule_flag::IS_WHITELIST_RULE) == 0 {
                        return Err(RuleError::WhitelistOnly("csp"));
                    }
                    flags |= rule_flag::IS_CSP_RULE;
                    if let Some(v) = val {
                        modifier_values.insert("csp".to_string(), v.to_string());
                    }
                }
                "permissions" => {
                    if val.is_none() && (flags & rule_flag::IS_WHITELIST_RULE) == 0 {
                        return Err(RuleError::WhitelistOnly("permissions"));
                    }
                    flags |= rule_flag::IS_PERMISSIONS_RULE;
                    if let Some(v) = val {
                        modifier_values.insert("permissions".to_string(), v.to_string());
                    }
                }
                "referrerpolicy" => {
                    flags |= rule_flag::IS_REFERRERPOLICY_RULE;
                    if let Some(v) = val {
                        modifier_values.insert("referrerpolicy".to_string(), v.to_string());
                    }
                }
                "stealth" => {
                    if (flags & rule_flag::IS_WHITELIST_RULE) == 0 {
                        return Err(RuleError::WhitelistOnly("stealth"));
                    }
                    flags |= rule_flag::IS_STEALTH_RULE;
                    if let Some(v) = val {
                        modifier_values.insert("stealth".to_string(), v.to_string());
                    }
                }
                "extension" => {
                    if (flags & rule_flag::IS_WHITELIST_RULE) == 0 {
                        return Err(RuleError::WhitelistOnly("extension"));
                    }
                    flags |= rule_flag::IS_EXTENSION_RULE;
                }
                "redirect" | "redirect-rule" => {
                    flags |= rule_flag::IS_REDIRECT_RULE;
                    if let Some(v) = val {
                        redirect_key = Some(v.to_string());
                    }
                }
                "method" => {
                    let list = val.ok_or_else(|| RuleError::UppercaseMethod(String::new()))?;
                    for m in list.split('|').map(str::trim).filter(|m| !m.is_empty()) {
                        if !m.bytes().all(|b| b.is_ascii_lowercase()) {
                            return Err(RuleError::UppercaseMethod(m.to_string()));
                        }
                        methods.insert(m.to_string());
                    }
                }
                "all" | "network" => {}
                other => return Err(RuleError::UnknownModifier(other.to_string())),
            }
            non_domain_opts.push(opt.to_string());
        }
    }

    // Trusted-only modifier gate (0x08680020)
    if !is_trusted && (flags & rule_flag::TRUSTED_ONLY_MASK) != 0 {
        return Err(RuleError::TrustedModifierRequired);
    }

    let case_sensitive = (flags & rule_flag::IS_CASE_SENSITIVE) != 0;
    let (pattern, shortcut) = if pattern_str.is_empty() || pattern_str == "*" {
        (PatternKind::Any, None)
    } else if pattern_str.len() >= 2 && pattern_str.starts_with('/') && pattern_str.ends_with('/') {
        let inner = &pattern_str[1..pattern_str.len() - 1];
        let re = regex::RegexBuilder::new(inner)
            .case_insensitive(!case_sensitive)
            .build()
            .map_err(|e| RuleError::InvalidRegex(e.to_string()))?;
        let shortcut = if !inner.bytes().any(|b| b"\\^$.*+?()[]{}|".contains(&b)) {
            extract_shortcut(inner)
        } else {
            None
        };
        (PatternKind::Regex(re), shortcut)
    } else if let Some(rest) = pattern_str.strip_prefix("||") {
        let normalized = if case_sensitive {
            rest.to_string()
        } else {
            rest.to_ascii_lowercase()
        };
        let sc = extract_shortcut(&normalized);
        (PatternKind::DomainAnchor(normalized), sc)
    } else if let Some(rest) = pattern_str.strip_prefix('|') {
        let normalized = if case_sensitive {
            rest.to_string()
        } else {
            rest.to_ascii_lowercase()
        };
        let sc = extract_shortcut(&normalized);
        (PatternKind::ExactAnchor(normalized), sc)
    } else {
        let normalized = if case_sensitive {
            pattern_str.to_string()
        } else {
            pattern_str.to_ascii_lowercase()
        };
        let sc = extract_shortcut(&normalized);
        (PatternKind::Wildcard(normalized), sc)
    };

    // Strip `badfilter` token to produce canonical lookup keys
    let stripped_badfilter_text = strip_badfilter_token(trimmed);
    let decomposable_key = if non_domain_opts.is_empty() {
        format!("{}{}", if flags & rule_flag::IS_WHITELIST_RULE != 0 { "@@" } else { "" }, pattern_str)
    } else {
        non_domain_opts.sort();
        format!(
            "{}{}${}",
            if flags & rule_flag::IS_WHITELIST_RULE != 0 { "@@" } else { "" },
            pattern_str,
            non_domain_opts.join(",")
        )
    };

    Ok(ParsedRule {
        id: 0,
        filter_id,
        raw_text: trimmed.to_string(),
        stripped_badfilter_text,
        decomposable_key,
        flags,
        req_include,
        req_exclude,
        third_party,
        from_include,
        from_exclude,
        to_include,
        methods,
        pattern,
        shortcut,
        redirect_key,
        modifier_values,
    })
}

fn apply_req_type(include: &mut u32, exclude: &mut u32, negated: bool, bit: u32) {
    if negated {
        *exclude |= bit;
    } else {
        *include |= bit;
    }
}

fn split_rule_options(body: &str) -> (&str, Option<&str>) {
    // Skip regex literal delimiters when locating the trailing `$options`
    if body.starts_with('/') {
        let mut escaped = false;
        for (i, ch) in body.char_indices().skip(1) {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
            } else if ch == '/' {
                let tail = &body[i + 1..];
                if let Some(opts) = tail.strip_prefix('$') {
                    return (&body[..i + 1], Some(opts));
                }
                return (body, None);
            }
        }
        return (body, None);
    }
    match body.rfind('$') {
        Some(idx) => (&body[..idx], Some(&body[idx + 1..])),
        None => (body, None),
    }
}

fn split_options_list(opts: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut in_regex = false;
    let mut escaped = false;
    for (i, ch) in opts.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '/' => in_regex = !in_regex,
            ',' if !in_regex => {
                out.push(&opts[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(&opts[start..]);
    out
}

fn strip_badfilter_token(raw: &str) -> String {
    let (prefix, opts) = match raw.rfind('$') {
        Some(idx) => (&raw[..idx], &raw[idx + 1..]),
        None => return raw.to_string(),
    };
    let filtered: Vec<&str> = split_options_list(opts)
        .into_iter()
        .map(str::trim)
        .filter(|o| !o.eq_ignore_ascii_case("badfilter"))
        .collect();
    if filtered.is_empty() {
        prefix.to_string()
    } else {
        format!("{prefix}${}", filtered.join(","))
    }
}

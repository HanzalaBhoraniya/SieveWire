//! Parental Control (whitelist > blacklist > adult-domain check, 11 SafeSearch patterns
//! across 9 engines, executable download blocker, Argon2 salted password hash verification)
//! and SafeBrowsing fail-open trait (`specs/04` §4.5).

use std::collections::BTreeSet;
use std::sync::OnceLock;

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use rand::RngCore;
use regex::Regex;
use sievewire_core::parental_action;
use url::Url;

/// Executable download extensions blocked by Parental Control (fixed `.scr` from `.src` typo!).
pub const BLOCKED_EXECUTABLE_EXTENSIONS: [&str; 5] = [".exe", ".msi", ".bat", ".cmd", ".scr"];

/// Async/domain check status matching `DCS_* (0..3)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainCheckStatus {
    Unknown = 0,
    Ok = 1,
    Blocked = 2,
    Fail = 3,
}

/// SafeBrowsing check outcome (`PASS = 1`, `BLOCKED = 2`, `PENDING = 4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SafeBrowsingResult {
    Pass = 1,
    Blocked = 2,
    Pending = 4,
}

/// Mutation target for a SafeSearch rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SafeSearchKind {
    QueryParam,
    Header,
}

/// Compiled SafeSearch entry.
pub struct SafeSearchPattern {
    pub engine: &'static str,
    pub regex_str: &'static str,
    pub kind: SafeSearchKind,
    pub key: &'static str,
    pub value: &'static str,
}

/// All 11 verified SafeSearch patterns across 9 search engines (`specs/04` §4.5 §2.5),
/// anchored strictly to the URL host so query parameters cannot trigger false rewrites.
pub const SAFE_SEARCH_PATTERNS: [SafeSearchPattern; 11] = [
    SafeSearchPattern {
        engine: "google",
        regex_str: r"^https?://(?:[^/?#]*\.)?google\.[a-z.]+/search\b.*[?&]q=",
        kind: SafeSearchKind::QueryParam,
        key: "safe",
        value: "active",
    },
    SafeSearchPattern {
        engine: "yandex",
        regex_str: r"^https?://(?:[^/?#]*\.)?yandex\.[a-z.]+/video/search\b",
        kind: SafeSearchKind::QueryParam,
        key: "family",
        value: "1",
    },
    SafeSearchPattern {
        engine: "yandex",
        regex_str: r"^https?://(?:[^/?#]*\.)?yandex\.[a-z.]+/(?:yand)?search\b",
        kind: SafeSearchKind::Header,
        key: "X-Yandex-Family-Search",
        value: "yes",
    },
    SafeSearchPattern {
        engine: "ya.ru",
        regex_str: r"^https?://(?:[^/?#]*\.)?ya\.ru/video/search\b",
        kind: SafeSearchKind::QueryParam,
        key: "family",
        value: "1",
    },
    SafeSearchPattern {
        engine: "ya.ru",
        regex_str: r"^https?://(?:[^/?#]*\.)?ya\.ru/(?:yand)?search\b",
        kind: SafeSearchKind::Header,
        key: "X-Yandex-Family-Search",
        value: "yes",
    },
    SafeSearchPattern {
        engine: "bing",
        regex_str: r"^https?://(?:[^/?#]*\.)?bing\.com/search\b",
        kind: SafeSearchKind::QueryParam,
        key: "adlt",
        value: "strict",
    },
    SafeSearchPattern {
        engine: "yahoo",
        regex_str: r"^https?://(?:[^/?#]*\.)?yahoo\.com/search\b",
        kind: SafeSearchKind::QueryParam,
        key: "vm",
        value: "r",
    },
    SafeSearchPattern {
        engine: "rambler",
        regex_str: r"^https?://(?:[^/?#]*\.)?rambler\.ru/search\b",
        kind: SafeSearchKind::QueryParam,
        key: "adult",
        value: "family",
    },
    SafeSearchPattern {
        engine: "ask",
        regex_str: r"^https?://(?:[^/?#]*\.)?ask\.com/web\b",
        kind: SafeSearchKind::QueryParam,
        key: "adt",
        value: "0",
    },
    SafeSearchPattern {
        engine: "duckduckgo",
        regex_str: r"^https?://(?:[^/?#]*\.)?duckduckgo\.com(?:/|$|\?)",
        kind: SafeSearchKind::QueryParam,
        key: "kp",
        value: "1",
    },
    SafeSearchPattern {
        engine: "so.com",
        regex_str: r"^https?://(?:[^/?#]*\.)?so\.com/s\b",
        kind: SafeSearchKind::QueryParam,
        key: "fr",
        value: "shaonian",
    },
];

fn compiled_safe_search_regexes() -> &'static [Regex] {
    static COMPILED: OnceLock<Vec<Regex>> = OnceLock::new();
    COMPILED.get_or_init(|| {
        SAFE_SEARCH_PATTERNS
            .iter()
            .map(|p| Regex::new(p.regex_str).expect("valid SafeSearch regex"))
            .collect()
    })
}

/// Result of applying SafeSearch enforcement to an outgoing request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafeSearchOutcome {
    pub url: String,
    pub added_headers: Vec<(String, String)>,
    pub engine: Option<&'static str>,
    pub action_bits: u32,
}

/// Applies all 11 verified SafeSearch rules across 9 search engines to `raw_url`.
pub fn apply_safe_search(raw_url: &str) -> SafeSearchOutcome {
    let regexes = compiled_safe_search_regexes();
    let lower = raw_url.to_ascii_lowercase();

    for (pat, re) in SAFE_SEARCH_PATTERNS.iter().zip(regexes.iter()) {
        if !re.is_match(&lower) {
            continue;
        }
        match pat.kind {
            SafeSearchKind::QueryParam => {
                if let Ok(mut parsed) = Url::parse(raw_url) {
                    let mut pairs: Vec<(String, String)> = parsed
                        .query_pairs()
                        .filter(|(k, _)| !k.eq_ignore_ascii_case(pat.key))
                        .map(|(k, v)| (k.into_owned(), v.into_owned()))
                        .collect();
                    pairs.push((pat.key.to_string(), pat.value.to_string()));
                    let mut ser = parsed.query_pairs_mut();
                    ser.clear();
                    for (k, v) in pairs {
                        ser.append_pair(&k, &v);
                    }
                    drop(ser);
                    return SafeSearchOutcome {
                        url: parsed.to_string(),
                        added_headers: Vec::new(),
                        engine: Some(pat.engine),
                        action_bits: parental_action::EPCA_MODIFIED_BY_SAFE_SEARCH,
                    };
                }
            }
            SafeSearchKind::Header => {
                return SafeSearchOutcome {
                    url: raw_url.to_string(),
                    added_headers: vec![(pat.key.to_string(), pat.value.to_string())],
                    engine: Some(pat.engine),
                    action_bits: parental_action::EPCA_MODIFIED_BY_SAFE_SEARCH,
                };
            }
        }
    }

    SafeSearchOutcome {
        url: raw_url.to_string(),
        added_headers: Vec::new(),
        engine: None,
        action_bits: parental_action::EPCA_NONE,
    }
}

/// Returns true if the URL path ends with one of the 5 blocked executable extensions.
pub fn is_blocked_executable_download(raw_url: &str) -> bool {
    let path = Url::parse(raw_url)
        .map(|u| u.path().to_ascii_lowercase())
        .unwrap_or_else(|_| raw_url.split('?').next().unwrap_or(raw_url).to_ascii_lowercase());
    BLOCKED_EXECUTABLE_EXTENSIONS.iter().any(|ext| path.ends_with(ext))
}

/// Parental Control configuration with salted Argon2 password hash (never plaintext).
#[derive(Debug, Clone, Default)]
pub struct ParentalControlConfig {
    pub enabled: bool,
    pub safe_search_enabled: bool,
    pub block_executables_download: bool,
    pub block_adult_websites: bool,
    pub password_phc_hash: Option<String>,
    pub whitelist: BTreeSet<String>,
    pub blacklist: BTreeSet<String>,
}

/// Decision returned by `evaluate_parental_domain`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParentalDecision {
    pub blocked: bool,
    pub action_bits: u32,
}

fn domain_in_set(set: &BTreeSet<String>, host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    set.iter()
        .any(|d| {
            let dl = d.to_ascii_lowercase();
            h == dl || h.ends_with(&format!(".{dl}"))
        })
}

/// Evaluates Parental Control precedence: `whitelist > blacklist > adult-domain check`.
pub fn evaluate_parental_domain(
    cfg: &ParentalControlConfig,
    host: &str,
    adult_check_status: DomainCheckStatus,
) -> ParentalDecision {
    if !cfg.enabled {
        return ParentalDecision {
            blocked: false,
            action_bits: parental_action::EPCA_NONE,
        };
    }

    if domain_in_set(&cfg.whitelist, host) {
        return ParentalDecision {
            blocked: false,
            action_bits: parental_action::EPCA_CHECKED_BY_PARENTAL_CONTROL,
        };
    }

    if domain_in_set(&cfg.blacklist, host) {
        return ParentalDecision {
            blocked: true,
            action_bits: parental_action::EPCA_BLOCKED | parental_action::EPCA_CHECKED_BY_PARENTAL_CONTROL,
        };
    }

    if cfg.block_adult_websites && adult_check_status == DomainCheckStatus::Blocked {
        return ParentalDecision {
            blocked: true,
            action_bits: parental_action::EPCA_BLOCKED | parental_action::EPCA_CHECKED_BY_PARENTAL_CONTROL,
        };
    }

    ParentalDecision {
        blocked: false,
        action_bits: parental_action::EPCA_CHECKED_BY_PARENTAL_CONTROL,
    }
}

/// Hashes a Parental Control password using Argon2id with a random 16-byte CSPRNG salt.
pub fn hash_parental_password(password: &str) -> Result<String, String> {
    let mut salt_bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt_bytes);
    let salt = SaltString::encode_b64(&salt_bytes).map_err(|e| e.to_string())?;
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| e.to_string())?;
    Ok(hash.to_string())
}

/// Verifies a plaintext candidate against a stored Argon2 PHC string hash (constant-time).
pub fn verify_parental_password(password: &str, stored_phc_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(stored_phc_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// Trait implemented by SafeBrowsing V2 lookup backends.
/// Must fail open (`SafeBrowsingResult::Pass`) when upstream returns `DomainCheckStatus::Fail (3)`.
pub trait SafeBrowsingProvider {
    fn browsing_security_domain(&self) -> &str;
    fn check_domain(&self, host: &str, cache_only: bool) -> DomainCheckStatus;
}

/// Evaluates SafeBrowsing with immediate self-domain bypass and strict fail-open semantics.
pub fn check_safebrowsing(
    provider: &dyn SafeBrowsingProvider,
    host: &str,
    cache_only: bool,
) -> SafeBrowsingResult {
    let self_dom = provider.browsing_security_domain();
    if host.eq_ignore_ascii_case(self_dom)
        || host
            .to_ascii_lowercase()
            .ends_with(&format!(".{}", self_dom.to_ascii_lowercase()))
    {
        return SafeBrowsingResult::Pass;
    }

    match provider.check_domain(host, cache_only) {
        DomainCheckStatus::Blocked => SafeBrowsingResult::Blocked,
        DomainCheckStatus::Ok | DomainCheckStatus::Fail => SafeBrowsingResult::Pass, // Fail-open on error 3
        DomainCheckStatus::Unknown => {
            if cache_only {
                SafeBrowsingResult::Pass
            } else {
                SafeBrowsingResult::Pending
            }
        }
    }
}

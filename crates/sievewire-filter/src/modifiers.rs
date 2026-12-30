//! HTTP header, query parameter, CSP, Permissions-Policy, Referrer-Policy, cookie,
//! and URL transform modifiers (`specs/04` §4.2).

use chrono::{DateTime, Duration, Utc};
use regex::Regex;
use sievewire_core::modified_meta_reason;
use thiserror::Error;
use url::Url;

/// Exact 41 forbidden `$removeheader` names (`specs/04` §4.2 §2.4).
pub const FORBIDDEN_REMOVEHEADER_NAMES: [&str; 41] = [
    "access-control-allow-origin",
    "access-control-allow-credentials",
    "access-control-allow-headers",
    "access-control-allow-methods",
    "access-control-expose-headers",
    "access-control-max-age",
    "timing-allow-origin",
    "allow",
    "cross-origin-embedder-policy",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
    "content-security-policy",
    "content-security-policy-report-only",
    "expect-ct",
    "feature-policy",
    "origin-isolation",
    "strict-transport-security",
    "upgrade-insecure-requests",
    "x-content-type-options",
    "x-download-options",
    "x-frame-options",
    "x-permitted-cross-domain-policies",
    "x-powered-by",
    "x-xss-protection",
    "public-key-pins",
    "public-key-pins-report-only",
    "sec-websocket-key",
    "sec-websocket-extensions",
    "sec-websocket-accept",
    "sec-websocket-protocol",
    "sec-websocket-version",
    "p3p",
    "sec-fetch-mode",
    "sec-fetch-dest",
    "sec-fetch-site",
    "sec-fetch-user",
    "referrer-policy",
    "content-length",
    "accept",
    "accept-encoding",
    "host",
];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ModifierError {
    #[error("Blocking $removeheader rule must specify a header name")]
    EmptyRemoveHeader,
    #[error("Invalid HTTP header name: '{0}'")]
    InvalidHeaderName(String),
    #[error("Forbidden $removeheader header name: '{0}'")]
    ForbiddenHeader(String),
    #[error("$removeparam expression must not be empty")]
    EmptyRemoveParam,
    #[error("Invalid regex in modifier: {0}")]
    InvalidRegex(String),
    #[error("Invalid $cookie rule: {0}")]
    InvalidCookieRule(String),
    #[error("Invalid $csp value: {0}")]
    InvalidCsp(String),
    #[error("Invalid $referrerpolicy value: '{0}'")]
    InvalidReferrerPolicy(String),
}

/// Request vs Response header target (`UFMK_REQUEST=0`, `UFMK_RESPONSE=1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderMessageKind {
    Request = 0,
    Response = 1,
}

/// Parsed `$removeheader` rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoveHeaderRule {
    pub kind: HeaderMessageKind,
    pub header_name: Option<String>, // None only for bare @@$removeheader exception
    pub is_whitelist: bool,
    pub is_important: bool,
}

/// Returns true if `name` is allowed to be removed by `$removeheader`.
pub fn is_allowed_removeheader_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    !FORBIDDEN_REMOVEHEADER_NAMES.contains(&lower.as_str())
}

fn is_valid_header_token(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

/// Parses a `$removeheader` modifier parameter (value after `removeheader`).
pub fn parse_removeheader(
    param: Option<&str>,
    is_whitelist: bool,
    is_important: bool,
) -> Result<RemoveHeaderRule, ModifierError> {
    let Some(raw) = param.map(str::trim).filter(|s| !s.is_empty()) else {
        if is_whitelist {
            return Ok(RemoveHeaderRule {
                kind: HeaderMessageKind::Response,
                header_name: None,
                is_whitelist: true,
                is_important,
            });
        }
        return Err(ModifierError::EmptyRemoveHeader);
    };

    let (kind, name) = if let Some(req_name) = raw.strip_prefix("request:") {
        (HeaderMessageKind::Request, req_name.trim())
    } else {
        (HeaderMessageKind::Response, raw)
    };

    if !is_valid_header_token(name) {
        return Err(ModifierError::InvalidHeaderName(name.to_string()));
    }
    if !is_allowed_removeheader_name(name) {
        return Err(ModifierError::ForbiddenHeader(name.to_ascii_lowercase()));
    }

    Ok(RemoveHeaderRule {
        kind,
        header_name: Some(name.to_ascii_lowercase()),
        is_whitelist,
        is_important,
    })
}

/// Applies `$removeheader` rules to a header vector and returns `(modified_meta_bits, removed_names)`.
pub fn apply_removeheader(
    headers: &mut Vec<(String, String)>,
    rules: &[RemoveHeaderRule],
    kind: HeaderMessageKind,
) -> (u32, Vec<String>) {
    let mut removed = Vec::new();
    headers.retain(|(name, _)| {
        let lower = name.to_ascii_lowercase();
        let should_remove = eval_header_decision(rules, kind, &lower);
        if should_remove {
            removed.push(lower);
            false
        } else {
            true
        }
    });
    let bits = if removed.is_empty() {
        modified_meta_reason::MMR_NONE
    } else {
        modified_meta_reason::MMR_REMOVEHEADER_RULE
    };
    (bits, removed)
}

fn eval_header_decision(rules: &[RemoveHeaderRule], kind: HeaderMessageKind, name_lower: &str) -> bool {
    let mut matched_important_wl = false;
    let mut matched_wl = false;
    let mut matched_bl = false;

    for r in rules {
        if r.is_whitelist && r.header_name.is_none() {
            if r.is_important {
                return false;
            }
            matched_wl = true;
            continue;
        }
        if r.kind != kind {
            continue;
        }
        if r.header_name.as_deref() == Some(name_lower) {
            if r.is_whitelist {
                if r.is_important {
                    matched_important_wl = true;
                } else {
                    matched_wl = true;
                }
            } else {
                matched_bl = true;
            }
        }
    }

    if matched_important_wl {
        return false;
    }
    matched_bl && !matched_wl
}

// ---------------------------------------------------------------------------
// `$removeparam`
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum ParamMatcher {
    All,
    Exact(String),
    Regex(Regex),
}

/// Parsed `$removeparam` rule.
#[derive(Debug, Clone)]
pub struct RemoveParamRule {
    pub invert: bool,
    matcher: ParamMatcher,
    pub is_whitelist: bool,
    pub is_important: bool,
}

impl RemoveParamRule {
    pub fn matches_pair(&self, key: &str, value: &str) -> bool {
        let matched = match &self.matcher {
            ParamMatcher::All => true,
            ParamMatcher::Exact(target) => key == target || format!("{key}={value}") == *target,
            ParamMatcher::Regex(re) => re.is_match(key) || re.is_match(&format!("{key}={value}")),
        };
        if self.invert {
            !matched
        } else {
            matched
        }
    }
}

pub fn parse_removeparam(
    raw: Option<&str>,
    is_whitelist: bool,
    is_important: bool,
) -> Result<RemoveParamRule, ModifierError> {
    let Some(param) = raw else {
        return Ok(RemoveParamRule {
            invert: false,
            matcher: ParamMatcher::All,
            is_whitelist,
            is_important,
        });
    };
    let trimmed = param.trim();
    if trimmed.is_empty() || trimmed == "~" {
        return Err(ModifierError::EmptyRemoveParam);
    }
    let (invert, expr) = match trimmed.strip_prefix('~') {
        Some(rest) => (true, rest.trim()),
        None => (false, trimmed),
    };
    if expr.is_empty() {
        return Err(ModifierError::EmptyRemoveParam);
    }
    let matcher = if expr.len() >= 2 && expr.starts_with('/') && expr.ends_with('/') {
        let re = Regex::new(&expr[1..expr.len() - 1])
            .map_err(|e| ModifierError::InvalidRegex(e.to_string()))?;
        ParamMatcher::Regex(re)
    } else {
        ParamMatcher::Exact(expr.to_string())
    };
    Ok(RemoveParamRule {
        invert,
        matcher,
        is_whitelist,
        is_important,
    })
}

/// Applies `$removeparam` rules to a URL query string with `$important` whitelist short-circuit.
/// Returns `(rewritten_url, meta_bits, removed_keys)`.
pub fn apply_removeparam(raw_url: &str, rules: &[RemoveParamRule]) -> (String, u32, Vec<String>) {
    let Ok(mut parsed) = Url::parse(raw_url) else {
        return (raw_url.to_string(), 0, Vec::new());
    };
    let pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    if pairs.is_empty() {
        return (raw_url.to_string(), 0, Vec::new());
    }

    let mut kept = Vec::new();
    let mut removed = Vec::new();
    for (k, v) in pairs {
        let wl_important = rules
            .iter()
            .any(|r| r.is_whitelist && r.is_important && r.matches_pair(&k, &v));
        let wl = rules
            .iter()
            .any(|r| r.is_whitelist && r.matches_pair(&k, &v));
        let bl = !wl_important
            && !wl
            && rules.iter().any(|r| !r.is_whitelist && r.matches_pair(&k, &v));
        if bl {
            removed.push(k);
        } else {
            kept.push((k, v));
        }
    }

    if removed.is_empty() {
        return (raw_url.to_string(), 0, Vec::new());
    }
    if kept.is_empty() {
        parsed.set_query(None);
    } else {
        let mut ser = parsed.query_pairs_mut();
        ser.clear();
        for (k, v) in kept {
            ser.append_pair(&k, &v);
        }
        drop(ser);
    }
    (
        parsed.to_string(),
        modified_meta_reason::MMR_REMOVEPARAM_RULE,
        removed,
    )
}

// ---------------------------------------------------------------------------
// `$csp`, `$permissions`, `$referrerpolicy`
// ---------------------------------------------------------------------------

/// Validates a CSP directive string (rejects empty or empty semicolon directives like `a;;;b`,
/// while allowing a standard trailing semicolon such as `default-src 'self';`).
pub fn validate_csp_header(value: &str) -> Result<(), ModifierError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(ModifierError::InvalidCsp("empty CSP".to_string()));
    }
    if trimmed.contains('\r') || trimmed.contains('\n') {
        return Err(ModifierError::InvalidCsp("newline not allowed".to_string()));
    }
    let body = trimmed.strip_suffix(';').unwrap_or(trimmed).trim();
    if body.is_empty() {
        return Err(ModifierError::InvalidCsp(trimmed.to_string()));
    }
    for part in body.split(';') {
        if part.trim().is_empty() {
            return Err(ModifierError::InvalidCsp(trimmed.to_string()));
        }
    }
    Ok(())
}

/// Appends a validated `Content-Security-Policy` header and returns `MMR_CSP_RULE` when emitted.
pub fn apply_csp_header(headers: &mut Vec<(String, String)>, value: &str) -> u32 {
    if validate_csp_header(value).is_err() {
        return modified_meta_reason::MMR_NONE;
    }
    headers.push(("Content-Security-Policy".to_string(), value.trim().to_string()));
    modified_meta_reason::MMR_CSP_RULE
}

/// Appends a `Permissions-Policy` header and returns `MMR_PERMISSIONS_RULE`.
pub fn apply_permissions_header(headers: &mut Vec<(String, String)>, value: &str) -> u32 {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.contains('\r') || trimmed.contains('\n') {
        return modified_meta_reason::MMR_NONE;
    }
    headers.push(("Permissions-Policy".to_string(), trimmed.to_string()));
    modified_meta_reason::MMR_PERMISSIONS_RULE
}

/// Validates and appends a `Referrer-Policy` header (`a-z`, `A-Z`, `-`, `,` allowed).
pub fn apply_referrerpolicy_header(
    headers: &mut Vec<(String, String)>,
    value: &str,
) -> Result<u32, ModifierError> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphabetic() || b == b'-' || b == b',')
    {
        return Err(ModifierError::InvalidReferrerPolicy(trimmed.to_string()));
    }
    headers.push(("Referrer-Policy".to_string(), trimmed.to_string()));
    Ok(modified_meta_reason::MMR_REFERRERPOLICY_RULE)
}

// ---------------------------------------------------------------------------
// `$cookie` (maxAge monotonic clamp, sameSite=strict|lax, request/response)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CookieSameSite {
    Strict,
    Lax,
}

impl CookieSameSite {
    fn as_str(self) -> &'static str {
        match self {
            CookieSameSite::Strict => "strict",
            CookieSameSite::Lax => "lax",
        }
    }
}

#[derive(Debug, Clone)]
enum CookieNameMatcher {
    All,
    Prefix(String),
    Regex(Regex),
}

/// Parsed `$cookie` rule matching `specs/04` §4.2.
#[derive(Debug, Clone)]
pub struct CookieRule {
    matcher: CookieNameMatcher,
    pub max_age: Option<i32>,
    pub same_site: Option<CookieSameSite>,
    pub is_whitelist: bool,
    pub is_important: bool,
}

impl CookieRule {
    /// Returns true if this rule is eligible as a whitelist exemption (cannot specify `maxAge`/`sameSite`).
    pub fn is_pure_whitelist(&self) -> bool {
        self.is_whitelist && self.max_age.is_none() && self.same_site.is_none()
    }

    pub fn matches_name(&self, name: &str) -> bool {
        match &self.matcher {
            CookieNameMatcher::All => true,
            CookieNameMatcher::Prefix(p) => name.starts_with(p),
            CookieNameMatcher::Regex(re) => re.is_match(name),
        }
    }
}

/// Parses `$cookie=<name|/regex/>[;maxAge=<i32>][;sameSite=strict|lax]`.
pub fn parse_cookie_rule(
    raw: Option<&str>,
    is_whitelist: bool,
    is_important: bool,
) -> Result<CookieRule, ModifierError> {
    let Some(spec) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(CookieRule {
            matcher: CookieNameMatcher::All,
            max_age: None,
            same_site: None,
            is_whitelist,
            is_important,
        });
    };

    if spec.ends_with(';') {
        return Err(ModifierError::InvalidCookieRule(
            "trailing semicolon not allowed".to_string(),
        ));
    }

    let mut parts = spec.split(';');
    let name_part = parts.next().unwrap_or("").trim();
    let matcher = if name_part.is_empty() {
        CookieNameMatcher::All
    } else if name_part.starts_with('/') {
        if !name_part.ends_with('/') || name_part.len() < 2 {
            return Err(ModifierError::InvalidCookieRule(
                "unterminated regex delimiter".to_string(),
            ));
        }
        let re = Regex::new(&name_part[1..name_part.len() - 1])
            .map_err(|e| ModifierError::InvalidRegex(e.to_string()))?;
        CookieNameMatcher::Regex(re)
    } else {
        CookieNameMatcher::Prefix(name_part.to_string())
    };

    let mut max_age = None;
    let mut same_site = None;
    for attr in parts {
        let (k, v) = attr
            .split_once('=')
            .ok_or_else(|| ModifierError::InvalidCookieRule(format!("bad attribute '{attr}'")))?;
        match k.trim().to_ascii_lowercase().as_str() {
            "maxage" => {
                let parsed: i32 = v.trim().parse().map_err(|_| {
                    ModifierError::InvalidCookieRule(format!("invalid maxAge '{v}'"))
                })?;
                if parsed < 0 {
                    return Err(ModifierError::InvalidCookieRule(
                        "maxAge must be >= 0".to_string(),
                    ));
                }
                max_age = Some(parsed);
            }
            "samesite" => match v.trim().to_ascii_lowercase().as_str() {
                "strict" => same_site = Some(CookieSameSite::Strict),
                "lax" => same_site = Some(CookieSameSite::Lax),
                other => {
                    return Err(ModifierError::InvalidCookieRule(format!(
                        "wrong sameSite value '{other}'"
                    )));
                }
            },
            other => {
                return Err(ModifierError::InvalidCookieRule(format!(
                    "unknown attribute '{other}'"
                )));
            }
        }
    }

    Ok(CookieRule {
        matcher,
        max_age,
        same_site,
        is_whitelist,
        is_important,
    })
}

/// Applies `$cookie` rules to an HTTP request `Cookie` header.
/// Returns `(rebuilt_header, removed_cookie_names, meta_bits)`.
pub fn apply_cookie_request(cookie_header: &str, rules: &[CookieRule]) -> (String, Vec<String>, u32) {
    let mut kept = Vec::new();
    let mut removed = Vec::new();

    for entry in cookie_header.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        let name = entry.split('=').next().unwrap_or("").trim();
        let wl_important = rules
            .iter()
            .any(|r| r.is_pure_whitelist() && r.is_important && r.matches_name(name));
        let wl_any = rules.iter().any(|r| r.is_pure_whitelist() && r.matches_name(name));
        let bl = rules.iter().any(|r| !r.is_whitelist && r.matches_name(name));

        if !wl_important && bl && !wl_any {
            removed.push(name.to_string());
        } else {
            kept.push(entry.to_string());
        }
    }

    let bits = if removed.is_empty() {
        modified_meta_reason::MMR_NONE
    } else {
        modified_meta_reason::MMR_COOKIE_RULE
    };
    (kept.join("; "), removed, bits)
}

/// Rewrites an HTTP response `Set-Cookie` header using `$cookie` rules.
/// Enforces monotonic lifetime clamping (never extends a shorter existing `Max-Age`).
/// Returns `Some(modified_header)` if changed, `None` if untouched.
pub fn apply_cookie_response(
    set_cookie: &str,
    rules: &[CookieRule],
    now_utc: DateTime<Utc>,
) -> Option<String> {
    let mut segments: Vec<String> = set_cookie
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    if segments.is_empty() {
        return None;
    }

    let cookie_name = segments[0].split('=').next().unwrap_or("").trim().to_string();

    // Pure whitelist exemption skips modifying whitelist rules (those with maxAge/sameSite).
    if rules
        .iter()
        .any(|r| r.is_pure_whitelist() && r.matches_name(&cookie_name))
    {
        return None;
    }

    let mut changed = false;
    for rule in rules.iter().filter(|r| !r.is_whitelist && r.matches_name(&cookie_name)) {
        if let Some(ss) = rule.same_site {
            segments.retain(|s| !s.to_ascii_lowercase().starts_with("samesite="));
            segments.push(format!("SameSite={}", ss.as_str()));
            changed = true;
        }
        if let Some(target_max_age) = rule.max_age {
            let max_age_secs = segments.iter().find_map(|s| {
                let lower = s.to_ascii_lowercase();
                lower.strip_prefix("max-age=").and_then(|v| v.trim().parse::<i64>().ok())
            });
            let expires_secs = segments.iter().find_map(|s| {
                let idx = s.find('=')?;
                if !s[..idx].trim().eq_ignore_ascii_case("expires") {
                    return None;
                }
                let raw = s[idx + 1..].trim();
                let dt = DateTime::parse_from_rfc2822(raw)
                    .map(|d| d.with_timezone(&Utc))
                    .or_else(|_| {
                        chrono::NaiveDateTime::parse_from_str(raw, "%a, %d %b %Y %H:%M:%S GMT")
                            .map(|n| n.and_utc())
                    })
                    .ok()?;
                Some((dt - now_utc).num_seconds())
            });
            let existing_lifetime = match (max_age_secs, expires_secs) {
                (Some(m), Some(e)) => Some(m.min(e)),
                (Some(m), None) => Some(m),
                (None, Some(e)) => Some(e),
                (None, None) => None,
            };
            // Never extend an already-shorter cookie lifetime (specs/04 §4.2 return codes 3/4)
            let should_clamp = match existing_lifetime {
                Some(cur) => cur > i64::from(target_max_age),
                None => true,
            };
            if should_clamp {
                segments.retain(|s| {
                    let l = s.to_ascii_lowercase();
                    !l.starts_with("max-age=") && !l.starts_with("expires=")
                });
                segments.push(format!("Max-Age={target_max_age}"));
                let expires_dt = if target_max_age == 0 {
                    DateTime::<Utc>::UNIX_EPOCH
                } else {
                    now_utc + Duration::seconds(i64::from(target_max_age))
                };
                segments.push(format!(
                    "Expires={}",
                    expires_dt.format("%a, %d %b %Y %H:%M:%S GMT")
                ));
                changed = true;
            }
        }
    }

    if changed {
        Some(segments.join("; "))
    } else {
        None
    }
}

/// Applies `$urltransform` regex replacement rules (`/pattern/replacement/`).
pub fn apply_urltransform(raw_url: &str, specs: &[&str]) -> (String, u32) {
    let mut current = raw_url.to_string();
    let mut changed = false;

    for spec in specs {
        let Some(rest) = spec.strip_prefix('/') else {
            continue;
        };
        if let Some((pat, tail)) = rest.split_once('/') {
            let rep = tail.strip_suffix('/').unwrap_or(tail);
            if let Ok(re) = Regex::new(pat) {
                let next = re.replace_all(&current, rep).into_owned();
                if next != current {
                    current = next;
                    changed = true;
                }
            }
        }
    }

    let bits = if changed {
        modified_meta_reason::MMR_URLTRANSFORM_RULE
    } else {
        modified_meta_reason::MMR_NONE
    };
    (current, bits)
}

//! Streaming HTML element remover (`$$` / `$@$`) powered by `lol_html` and cosmetic
//! CSS / ExtendedCSS selector collector (`specs/04` §4.3).

use std::collections::HashMap;

use lol_html::{element, rewrite_str, RewriteStrSettings};
use regex::Regex;
use sievewire_core::modified_content_reason;
use thiserror::Error;

/// Exact 10-tag collapsible resource set (`specs/04` §4.3).
pub const COLLAPSIBLE_TAGS: [&str; 10] = [
    "img",
    "iframe",
    "fencedframe",
    "object",
    "embed",
    "script",
    "link",
    "portal",
    "video",
    "source",
];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum HtmlRuleError {
    #[error("Rule missing $$ or $@$ marker")]
    MissingMarker,
    #[error("min-length ({min}) exceeds max-length ({max})")]
    InvalidLengthBounds { min: usize, max: usize },
    #[error("Pseudo-class '{0}' is forbidden on parent selector")]
    PseudoForbiddenOnParent(&'static str),
    #[error("Duplicate content/pseudo-class matcher on selector")]
    DuplicateContentMatcher,
    #[error("Invalid regex in HTML rule: {0}")]
    InvalidRegex(String),
    #[error("HTML rewrite failed: {0}")]
    RewriteError(String),
}

/// Content predicate compiled from `:contains(...)`, `:has-text(...)`, `:abp-contains(...)`,
/// `tag-content`, or `wildcard`.
#[derive(Debug, Clone)]
pub enum ContentMatcher {
    Substring(String),
    Regex(Regex),
}

/// Parsed `$$` (removal) or `$@$` (exception) HTML filtering rule.
#[derive(Debug, Clone)]
pub struct HtmlFilterRule {
    pub is_exception: bool,
    pub raw_text: String,
    pub tag_name: String,
    pub attrs: HashMap<String, Option<String>>,
    pub min_length: Option<usize>,
    pub max_length: Option<usize>,
    pub content_matcher: Option<ContentMatcher>,
}

/// Parses a `$$` or `$@$` HTML content filtering rule enforcing parent pseudo-class
/// restrictions and `min-length <= max-length`.
pub fn parse_html_rule(raw: &str) -> Result<HtmlFilterRule, HtmlRuleError> {
    let trimmed = raw.trim();
    let (is_exception, selector) = if let Some(idx) = trimmed.find("$@$") {
        (true, trimmed[idx + 3..].trim())
    } else if let Some(idx) = trimmed.find("$$") {
        (false, trimmed[idx + 2..].trim())
    } else {
        return Err(HtmlRuleError::MissingMarker);
    };

    // Check parent selector segments for forbidden content pseudo-classes
    if let Some((parent, _child)) = selector.rsplit_once('>') {
        for forbidden in [":contains(", ":has-text(", ":abp-contains(", "tag-content", "wildcard"] {
            if parent.contains(forbidden) {
                return Err(HtmlRuleError::PseudoForbiddenOnParent(forbidden));
            }
        }
    }

    let target = selector
        .rsplit_once('>')
        .map(|(_, c)| c.trim())
        .unwrap_or(selector);

    let mut tag_name = String::new();
    let mut attrs: HashMap<String, Option<String>> = HashMap::new();
    let mut min_length: Option<usize> = None;
    let mut max_length: Option<usize> = None;
    let mut content_matcher: Option<ContentMatcher> = None;

    // Extract tag name before `[` or `:`
    let tag_end = target
        .find(|c| c == '[' || c == ':')
        .unwrap_or(target.len());
    tag_name.push_str(&target[..tag_end].trim().to_ascii_lowercase());

    // Parse `[attr="val"]` segments
    let mut rest = &target[tag_end..];
    while let Some(open) = rest.find('[') {
        let Some(close_rel) = rest[open + 1..].find(']') else {
            break;
        };
        let inside = rest[open + 1..open + 1 + close_rel].trim();
        if let Some((k, v_raw)) = inside.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v_raw.trim().trim_matches('"').trim_matches('\'');
            match key.as_str() {
                "min-length" => min_length = val.parse().ok(),
                "max-length" => max_length = val.parse().ok(),
                "tag-content" => {
                    if content_matcher.is_some() {
                        return Err(HtmlRuleError::DuplicateContentMatcher);
                    }
                    content_matcher = Some(ContentMatcher::Substring(val.to_string()));
                }
                "wildcard" => {
                    if content_matcher.is_some() {
                        return Err(HtmlRuleError::DuplicateContentMatcher);
                    }
                    let pat = regex::escape(val).replace("\\*", ".*").replace("\\?", ".");
                    let re = Regex::new(&format!("(?is){pat}"))
                        .map_err(|e| HtmlRuleError::InvalidRegex(e.to_string()))?;
                    content_matcher = Some(ContentMatcher::Regex(re));
                }
                _ => {
                    attrs.insert(key, Some(val.to_string()));
                }
            }
        } else if !inside.is_empty() {
            attrs.insert(inside.to_ascii_lowercase(), None);
        }
        rest = &rest[open + 1 + close_rel + 1..];
    }

    // Parse `:contains(...)`, `:has-text(...)`, `:abp-contains(...)`
    let mut pseudo_scan = target;
    for pseudo in [":contains(", ":has-text(", ":abp-contains("] {
        while let Some(start) = pseudo_scan.find(pseudo) {
            let inner_start = start + pseudo.len();
            let Some(end_rel) = pseudo_scan[inner_start..].find(')') else {
                break;
            };
            let arg = pseudo_scan[inner_start..inner_start + end_rel].trim();
            if content_matcher.is_some() {
                return Err(HtmlRuleError::DuplicateContentMatcher);
            }
            if arg.starts_with('/') && arg.len() >= 2 {
                if let Some(last_slash) = arg.rfind('/') {
                    let pat = &arg[1..last_slash];
                    let flags = &arg[last_slash + 1..];
                    let re = regex::RegexBuilder::new(pat)
                        .case_insensitive(flags.contains('i'))
                        .dot_matches_new_line(flags.contains('s'))
                        .build()
                        .map_err(|e| HtmlRuleError::InvalidRegex(e.to_string()))?;
                    content_matcher = Some(ContentMatcher::Regex(re));
                }
            } else {
                content_matcher = Some(ContentMatcher::Substring(arg.to_string()));
            }
            pseudo_scan = &pseudo_scan[inner_start + end_rel + 1..];
        }
    }

    if let (Some(min), Some(max)) = (min_length, max_length) {
        if min > max {
            return Err(HtmlRuleError::InvalidLengthBounds { min, max });
        }
    }

    Ok(HtmlFilterRule {
        is_exception,
        raw_text: trimmed.to_string(),
        tag_name,
        attrs,
        min_length,
        max_length,
        content_matcher,
    })
}

/// Checks if a rule's attribute map matches an HTML element's attributes.
pub fn element_attrs_match(rule: &HtmlFilterRule, el_attrs: &[(String, String)]) -> bool {
    for (req_k, req_v) in &rule.attrs {
        let Some((_, actual)) = el_attrs.iter().find(|(k, _)| k.eq_ignore_ascii_case(req_k)) else {
            return false;
        };
        if let Some(expected) = req_v {
            if expected.is_empty() {
                if !actual.is_empty() {
                    return false;
                }
            } else if !actual.contains(expected.as_str()) {
                return false;
            }
        }
    }
    true
}

/// Extracts collapsible subresource URLs using the spec attribute priority:
/// `src` -> `data-rocketsrc` -> `data-src` (media/frames), `href` (`a`/`link`).
pub fn extract_element_resource_url<'a>(tag: &str, attrs: &'a [(String, String)]) -> Option<&'a str> {
    let tag_l = tag.to_ascii_lowercase();
    let candidates: &[&str] = match tag_l.as_str() {
        "a" | "link" => &["href"],
        "object" => &["data", "codebase"],
        "img" | "iframe" | "fencedframe" | "embed" | "script" | "portal" | "video" | "source" => {
            &["src", "data-rocketsrc", "data-src"]
        }
        _ => return None,
    };
    for attr_name in candidates {
        if let Some((_, val)) = attrs.iter().find(|(k, _)| k.eq_ignore_ascii_case(attr_name)) {
            if !val.is_empty() {
                return Some(val.as_str());
            }
        }
    }
    None
}

/// Streams HTML through `lol_html` and removes elements matching non-exempted `$$` rules.
/// Returns `(rewritten_html, content_reason_bits, removed_rules)`.
pub fn apply_html_rules(
    html: &str,
    rules: &[HtmlFilterRule],
) -> Result<(String, u32, Vec<String>), HtmlRuleError> {
    let exceptions: Vec<&HtmlFilterRule> = rules.iter().filter(|r| r.is_exception).collect();
    let blockers: Vec<&HtmlFilterRule> = rules
        .iter()
        .filter(|r| !r.is_exception && !r.tag_name.is_empty())
        .collect();

    if blockers.is_empty() {
        return Ok((html.to_string(), modified_content_reason::MCR_NONE, Vec::new()));
    }

    let mut removed_rules: Vec<String> = Vec::new();
    let mut matched_flags: Vec<(String, std::sync::Arc<std::sync::atomic::AtomicBool>)> = Vec::new();
    let mut handlers = Vec::new();
    let mut text_rules: Vec<&HtmlFilterRule> = Vec::new();

    for rule in blockers {
        if rule.content_matcher.is_some() || rule.min_length.is_some() || rule.max_length.is_some() {
            text_rules.push(rule);
            continue;
        }
        let exempt = exceptions
            .iter()
            .any(|ex| ex.tag_name == rule.tag_name && ex.attrs == rule.attrs);
        if exempt {
            continue;
        }
        let mut css_sel = rule.tag_name.clone();
        for (k, v) in &rule.attrs {
            if let Some(val) = v {
                if val.is_empty() {
                    css_sel.push_str(&format!("[{k}=\"\"]"));
                } else {
                    let esc = val.replace('"', "\\\"");
                    css_sel.push_str(&format!("[{k}*=\"{esc}\"]"));
                }
            } else {
                css_sel.push_str(&format!("[{k}]"));
            }
        }
        let hit = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hit_cb = std::sync::Arc::clone(&hit);
        handlers.push(element!(css_sel, move |el| {
            hit_cb.store(true, std::sync::atomic::Ordering::Relaxed);
            el.remove();
            Ok(())
        }));
        matched_flags.push((rule.raw_text.clone(), hit));
    }

    let mut output = if handlers.is_empty() {
        html.to_string()
    } else {
        rewrite_str(
            html,
            RewriteStrSettings {
                element_content_handlers: handlers,
                ..RewriteStrSettings::default()
            },
        )
        .map_err(|e| HtmlRuleError::RewriteError(e.to_string()))?
    };

    for (raw_text, hit) in matched_flags {
        if hit.load(std::sync::atomic::Ordering::Relaxed) {
            removed_rules.push(raw_text);
        }
    }

    // Apply content-matching `$$` rules (e.g., `script:has-text(/bad/i)`) on matching elements
    for rule in text_rules {
        let open_pat = format!(r"(?is)<{}(?:\s[^>]*)?>(.*?)</{}>", regex::escape(&rule.tag_name), regex::escape(&rule.tag_name));
        if let Ok(re) = Regex::new(&open_pat) {
            let mut matched_any = false;
            output = re
                .replace_all(&output, |caps: &regex::Captures<'_>| {
                    let full = caps.get(0).map(|m| m.as_str()).unwrap_or("");
                    let inner = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                    if let Some(min) = rule.min_length {
                        if full.len() < min {
                            return full.to_string();
                        }
                    }
                    if let Some(max) = rule.max_length {
                        if full.len() > max {
                            return full.to_string();
                        }
                    }
                    let text_ok = match &rule.content_matcher {
                        Some(ContentMatcher::Substring(s)) => inner.contains(s.as_str()),
                        Some(ContentMatcher::Regex(cre)) => cre.is_match(inner),
                        None => true,
                    };
                    if text_ok {
                        matched_any = true;
                        String::new()
                    } else {
                        full.to_string()
                    }
                })
                .into_owned();
            if matched_any {
                removed_rules.push(rule.raw_text.clone());
            }
        }
    }

    let bits = if output != html {
        modified_content_reason::MCR_HTML_ELEM_REMOVED
    } else {
        modified_content_reason::MCR_NONE
    };
    Ok((output, bits, removed_rules))
}

/// Per-document cosmetic CSS & ExtendedCSS injection bundle (`specs/04` §4.3).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CosmeticPayload {
    pub common_css: String,
    pub specific_css: String,
    pub extended_css_rules: Vec<String>,
    pub content_reason_bits: u32,
}

/// Collects generic (`##`), domain-specific (`example.com##`), and exception (`#@#`)
/// cosmetic CSS & ExtendedCSS selectors for a given host.
pub fn collect_cosmetic_payload(rules: &[&str], host: &str) -> CosmeticPayload {
    let host_l = host.to_ascii_lowercase();
    let mut exceptions = Vec::new();
    let mut generic = Vec::new();
    let mut specific = Vec::new();
    let mut extended = Vec::new();

    for raw in rules {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('!') {
            continue;
        }
        if let Some((doms, sel)) = line.split_once("#@#") {
            if domain_list_matches(doms, &host_l) {
                exceptions.push(sel.trim().to_string());
            }
        } else if let Some((doms, sel)) = line.split_once("##") {
            let sel = sel.trim();
            if sel.is_empty() {
                continue;
            }
            if doms.is_empty() {
                generic.push(sel.to_string());
            } else if domain_list_matches(doms, &host_l) {
                if sel.contains(":has(") || sel.contains(":contains(") || sel.contains(":-abp-") {
                    extended.push(sel.to_string());
                } else {
                    specific.push(sel.to_string());
                }
            }
        }
    }

    generic.retain(|s| !exceptions.contains(s));
    specific.retain(|s| !exceptions.contains(s));
    extended.retain(|s| !exceptions.contains(s));

    let common_css = if generic.is_empty() {
        String::new()
    } else {
        format!("{} {{ display: none !important; }}", generic.join(", "))
    };
    let specific_css = if specific.is_empty() {
        String::new()
    } else {
        format!("{} {{ display: none !important; }}", specific.join(", "))
    };

    let bits = if !common_css.is_empty() || !specific_css.is_empty() || !extended.is_empty() {
        modified_content_reason::MCR_COSMETIC_RULE
    } else {
        modified_content_reason::MCR_NONE
    };

    CosmeticPayload {
        common_css,
        specific_css,
        extended_css_rules: extended,
        content_reason_bits: bits,
    }
}

fn domain_list_matches(doms: &str, host: &str) -> bool {
    let mut has_pos = false;
    let mut matched_pos = false;
    for d in doms.split(',').map(str::trim).filter(|d| !d.is_empty()) {
        if let Some(exc) = d.strip_prefix('~') {
            if host == exc || host.ends_with(&format!(".{exc}")) {
                return false;
            }
        } else {
            has_pos = true;
            if host == d || host.ends_with(&format!(".{d}")) {
                matched_pos = true;
            }
        }
    }
    if has_pos {
        matched_pos
    } else {
        true
    }
}

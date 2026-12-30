//! Content body editors: `$replace`, `$jsonprune`, `$xmlprune`, `$hls`, and extensible
//! scriptlet invocation helper (`specs/04` §4.4).
//!
//! No copyrighted third-party scriptlet bundle is copied into this crate.

use std::collections::HashMap;
use std::io::Cursor;

use quick_xml::events::Event;
use quick_xml::{Reader, Writer};
use regex::RegexBuilder;
use serde_json::Value;
use sievewire_core::{developer_mode_flags, modified_content_reason};
use thiserror::Error;

/// Exact 4-entry HLS magic header table (`specs/04` §4.4 §2.3).
pub const HLS_MAGIC_HEADERS: [&[u8]; 4] = [
    b"#EXTM3U\n",
    b"#EXTM3U\r\n",
    b"#EXT-X-VMAP-AD-BREAK\n",
    b"#EXT-X-VMAP-AD-BREAK\r\n",
];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum EditorError {
    #[error("Invalid $replace rule: {0}")]
    InvalidReplace(String),
    #[error("Unknown regex flag '{0}' in $replace (only i, s allowed)")]
    UnknownRegexFlag(char),
    #[error("Duplicate regex flag '{0}' in $replace")]
    DuplicateRegexFlag(char),
    #[error("Invalid JSON payload: {0}")]
    InvalidJson(String),
    #[error("Invalid XML payload: {0}")]
    InvalidXml(String),
    #[error("Invalid scriptlet call: {0}")]
    InvalidScriptlet(String),
}

// ---------------------------------------------------------------------------
// `$replace=/pattern/replacement/[is]`
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct ReplaceRule {
    regex: regex::Regex,
    replacement: String,
}

/// Compiles a `$replace=/pattern/replacement/[is]` rule rejecting flags other than `i`/`s`
/// and duplicate flags (`specs/04` §4.4 §2.2).
pub fn compile_replace_rule(raw: &str) -> Result<ReplaceRule, EditorError> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('/') {
        return Err(EditorError::InvalidReplace("must start with '/'".to_string()));
    }
    let (pattern, rest) = split_unescaped_slash(&trimmed[1..])
        .ok_or_else(|| EditorError::InvalidReplace("missing replacement delimiter".to_string()))?;
    let (replacement, flags) = split_unescaped_slash(rest)
        .ok_or_else(|| EditorError::InvalidReplace("missing closing '/' delimiter".to_string()))?;

    let mut case_insensitive = false;
    let mut dot_all = false;
    for ch in flags.chars() {
        match ch {
            'i' => {
                if case_insensitive {
                    return Err(EditorError::DuplicateRegexFlag('i'));
                }
                case_insensitive = true;
            }
            's' => {
                if dot_all {
                    return Err(EditorError::DuplicateRegexFlag('s'));
                }
                dot_all = true;
            }
            other => return Err(EditorError::UnknownRegexFlag(other)),
        }
    }

    let regex = RegexBuilder::new(pattern)
        .case_insensitive(case_insensitive)
        .dot_matches_new_line(dot_all)
        .unicode(true)
        .build()
        .map_err(|e| EditorError::InvalidReplace(e.to_string()))?;

    Ok(ReplaceRule {
        regex,
        replacement: replacement.to_string(),
    })
}

/// Applies compiled `$replace` rules sequentially, returning `(body, MCR_REPLACE_RULE | 0)`.
pub fn apply_replace_rules(body: &str, rules: &[ReplaceRule]) -> (String, u32) {
    let mut current = body.to_string();
    let mut changed = false;
    for rule in rules {
        let next = rule
            .regex
            .replace_all(&current, rule.replacement.as_str())
            .into_owned();
        if next != current {
            current = next;
            changed = true;
        }
    }
    let bits = if changed {
        modified_content_reason::MCR_REPLACE_RULE
    } else {
        modified_content_reason::MCR_NONE
    };
    (current, bits)
}

fn split_unescaped_slash(s: &str) -> Option<(&str, &str)> {
    let mut escaped = false;
    for (i, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
        } else if ch == '/' {
            return Some((&s[..i], &s[i + 1..]));
        }
    }
    None
}

// ---------------------------------------------------------------------------
// `$jsonprune`
// ---------------------------------------------------------------------------

/// Strips dotted key paths (supporting `*` wildcards) from a JSON body using `serde_json`.
/// Example: `paths = ["playerResponse.adPlacements", "data.*.sponsored"]`.
pub fn apply_jsonprune(body: &str, paths: &[&str]) -> Result<(String, u32), EditorError> {
    if paths.is_empty() {
        return Ok((body.to_string(), modified_content_reason::MCR_NONE));
    }
    let mut value: Value = serde_json::from_str(body.trim_start_matches('\u{feff}'))
        .map_err(|e| EditorError::InvalidJson(e.to_string()))?;

    let mut changed = false;
    for path in paths {
        let clean = path.trim().trim_start_matches("$.").replace(r"\,", ",");
        if clean.is_empty() {
            continue;
        }
        let segments: Vec<&str> = clean.split('.').filter(|s| !s.is_empty()).collect();
        if prune_json_value(&mut value, &segments) {
            changed = true;
        }
    }

    if !changed {
        return Ok((body.to_string(), modified_content_reason::MCR_NONE));
    }
    let serialized =
        serde_json::to_string(&value).map_err(|e| EditorError::InvalidJson(e.to_string()))?;
    Ok((serialized, modified_content_reason::MCR_JSONPRUNE_RULE))
}

fn prune_json_value(node: &mut Value, segments: &[&str]) -> bool {
    let Some((&head, tail)) = segments.split_first() else {
        return false;
    };
    let mut changed = false;
    match node {
        Value::Object(map) => {
            if tail.is_empty() {
                if head == "*" {
                    if !map.is_empty() {
                        map.clear();
                        changed = true;
                    }
                } else if map.remove(head).is_some() {
                    changed = true;
                }
            } else if head == "*" {
                for v in map.values_mut() {
                    changed |= prune_json_value(v, tail);
                }
            } else if let Some(child) = map.get_mut(head) {
                changed |= prune_json_value(child, tail);
            }
        }
        Value::Array(arr) => {
            if head == "*" {
                if tail.is_empty() {
                    if !arr.is_empty() {
                        arr.clear();
                        changed = true;
                    }
                } else {
                    for item in arr.iter_mut() {
                        changed |= prune_json_value(item, tail);
                    }
                }
            } else if let Ok(idx) = head.parse::<usize>() {
                if tail.is_empty() {
                    if idx < arr.len() {
                        arr.remove(idx);
                        changed = true;
                    }
                } else if let Some(child) = arr.get_mut(idx) {
                    changed |= prune_json_value(child, tail);
                }
            }
        }
        _ => {}
    }
    changed
}

// ---------------------------------------------------------------------------
// `$xmlprune` (strips UTF-8 BOM, prunes element/attribute nodes via quick-xml)
// ---------------------------------------------------------------------------

/// Prunes matching element tags (e.g., `//Ad`, `Ad`) and attributes (`@tracking`) from XML.
/// Strips UTF-8 BOM (`0xEF 0xBB 0xBF`) and aborts safely on truncated XML ending with `<`.
pub fn apply_xmlprune(xml_bytes: &[u8], selectors: &[&str]) -> Result<(Vec<u8>, u32), EditorError> {
    if selectors.is_empty() {
        return Ok((xml_bytes.to_vec(), modified_content_reason::MCR_NONE));
    }

    // Strip UTF-8 BOM if present
    let stripped = xml_bytes
        .strip_prefix(&[0xEF, 0xBB, 0xBF])
        .unwrap_or(xml_bytes);
    let xml_str =
        std::str::from_utf8(stripped).map_err(|e| EditorError::InvalidXml(e.to_string()))?;

    // Guard against truncated trailing `<`
    if xml_str.trim_end().ends_with('<') {
        return Ok((xml_bytes.to_vec(), modified_content_reason::MCR_NONE));
    }

    let mut elem_targets = Vec::new();
    let mut attr_targets = Vec::new();
    for sel in selectors {
        let clean = sel.trim().trim_start_matches('/');
        if clean.is_empty() {
            continue;
        }
        if let Some(attr) = clean.strip_prefix('@') {
            attr_targets.push(attr.to_string());
        } else {
            elem_targets.push(clean.to_string());
        }
    }

    let mut reader = Reader::from_str(xml_str);
    reader.config_mut().trim_text(false);
    let mut writer = Writer::new(Cursor::new(Vec::new()));
    let mut skip_depth: usize = 0;
    let mut changed = false;

    loop {
        match reader.read_event() {
            Ok(Event::Eof) => break,
            Ok(Event::Start(e)) => {
                if skip_depth > 0 {
                    skip_depth += 1;
                    continue;
                }
                let local = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                if elem_targets.iter().any(|t| t == &local) {
                    skip_depth = 1;
                    changed = true;
                    continue;
                }
                if attr_targets.is_empty() {
                    writer
                        .write_event(Event::Start(e.into_owned()))
                        .map_err(|err| EditorError::InvalidXml(err.to_string()))?;
                } else {
                    let mut rebuilt = e.to_owned();
                    rebuilt.clear_attributes();
                    for attr in e.attributes().flatten() {
                        let key = String::from_utf8_lossy(attr.key.as_ref()).into_owned();
                        if attr_targets.iter().any(|t| t == &key) {
                            changed = true;
                        } else {
                            rebuilt.push_attribute(attr);
                        }
                    }
                    writer
                        .write_event(Event::Start(rebuilt))
                        .map_err(|err| EditorError::InvalidXml(err.to_string()))?;
                }
            }
            Ok(Event::Empty(e)) => {
                if skip_depth > 0 {
                    continue;
                }
                let local = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                if elem_targets.iter().any(|t| t == &local) {
                    changed = true;
                    continue;
                }
                if attr_targets.is_empty() {
                    writer
                        .write_event(Event::Empty(e.into_owned()))
                        .map_err(|err| EditorError::InvalidXml(err.to_string()))?;
                } else {
                    let mut rebuilt = e.to_owned();
                    rebuilt.clear_attributes();
                    for attr in e.attributes().flatten() {
                        let key = String::from_utf8_lossy(attr.key.as_ref()).into_owned();
                        if attr_targets.iter().any(|t| t == &key) {
                            changed = true;
                        } else {
                            rebuilt.push_attribute(attr);
                        }
                    }
                    writer
                        .write_event(Event::Empty(rebuilt))
                        .map_err(|err| EditorError::InvalidXml(err.to_string()))?;
                }
            }
            Ok(Event::End(e)) => {
                if skip_depth > 0 {
                    skip_depth -= 1;
                    continue;
                }
                writer
                    .write_event(Event::End(e.into_owned()))
                    .map_err(|err| EditorError::InvalidXml(err.to_string()))?;
            }
            Ok(ev) => {
                if skip_depth == 0 {
                    writer
                        .write_event(ev.into_owned())
                        .map_err(|err| EditorError::InvalidXml(err.to_string()))?;
                }
            }
            Err(err) => return Err(EditorError::InvalidXml(err.to_string())),
        }
    }

    if !changed {
        return Ok((xml_bytes.to_vec(), modified_content_reason::MCR_NONE));
    }
    let out = writer.into_inner().into_inner();
    Ok((out, modified_content_reason::MCR_XMLPRUNE_RULE))
}

// ---------------------------------------------------------------------------
// `$hls` playlist ad-segment stripper
// ---------------------------------------------------------------------------

/// Checks the exact 4-entry HLS magic header table (`specs/04` §4.4 §2.3).
pub fn is_hls_playlist(body: &[u8]) -> bool {
    HLS_MAGIC_HEADERS.iter().any(|m| body.starts_with(m))
}

/// Removes matched HLS segment lines and their preceding `#EXTINF` / `#EXT-X-BYTERANGE`
/// / `#UPLYNK-SEGMENT` metadata lines when the body starts with a valid HLS magic header.
pub fn apply_hls(body: &str, patterns: &[&str]) -> (String, u32) {
    if patterns.is_empty() || !is_hls_playlist(body.as_bytes()) {
        return (body.to_string(), modified_content_reason::MCR_NONE);
    }

    enum HlsPattern<'a> {
        Regex(regex::Regex),
        Literal(&'a str),
    }

    let compiled: Vec<HlsPattern<'_>> = patterns
        .iter()
        .filter_map(|pat| {
            if pat.len() >= 2 && pat.starts_with('/') && pat.ends_with('/') {
                regex::Regex::new(&pat[1..pat.len() - 1])
                    .ok()
                    .map(HlsPattern::Regex)
            } else {
                Some(HlsPattern::Literal(*pat))
            }
        })
        .collect();

    let lines: Vec<&str> = body.lines().collect();
    let mut keep = vec![true; lines.len()];
    let mut changed = false;

    for (i, line) in lines.iter().enumerate() {
        let hit = compiled.iter().any(|pat| match pat {
            HlsPattern::Regex(re) => re.is_match(line),
            HlsPattern::Literal(s) => line.contains(s),
        });
        if hit {
            keep[i] = false;
            changed = true;
            // Also drop associated tag lines immediately preceding a segment URI
            let mut j = i;
            while j > 0 {
                j -= 1;
                let prev = lines[j].trim();
                if prev.starts_with("#EXTINF")
                    || prev.starts_with("#EXT-X-BYTERANGE")
                    || prev.starts_with("#EXT-X-PROGRAM-DATE-TIME")
                    || prev.starts_with("#EXT-X-DISCONTINUITY")
                    || prev.starts_with("#UPLYNK-SEGMENT")
                {
                    keep[j] = false;
                } else {
                    break;
                }
            }
        }
    }

    if !changed {
        return (body.to_string(), modified_content_reason::MCR_NONE);
    }

    let filtered: Vec<&str> = lines
        .into_iter()
        .enumerate()
        .filter_map(|(i, l)| if keep[i] { Some(l) } else { None })
        .collect();
    (filtered.join("\n"), modified_content_reason::MCR_HLS_RULE)
}

// ---------------------------------------------------------------------------
// Clean-room extensible scriptlet registry
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptletCall {
    pub name: String,
    pub args: Vec<String>,
}

/// Parses a `#%#//scriptlet('name', 'arg0', ...)` call enforcing single-style quotes
/// and rejecting trailing characters (`specs/04` §4.4).
pub fn parse_scriptlet_call(raw: &str) -> Result<ScriptletCall, EditorError> {
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix("#%#//scriptlet")
        .or_else(|| trimmed.strip_prefix("//scriptlet"))
        .unwrap_or(trimmed)
        .trim();
    let inner = inner
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .ok_or_else(|| EditorError::InvalidScriptlet("expected (...) wrapper".to_string()))?;

    let mut chars = inner.chars().peekable();
    let skip_ws = |it: &mut std::iter::Peekable<std::str::Chars<'_>>| {
        while matches!(it.peek(), Some(c) if c.is_ascii_whitespace()) {
            it.next();
        }
    };

    skip_ws(&mut chars);
    let quote = match chars.peek().copied() {
        Some(q @ ('\'' | '"')) => {
            chars.next();
            q
        }
        _ => return Err(EditorError::InvalidScriptlet("expected opening quote".to_string())),
    };

    let read_quoted = |it: &mut std::iter::Peekable<std::str::Chars<'_>>, q: char| -> Result<String, EditorError> {
        let mut out = String::new();
        let mut escaped = false;
        while let Some(c) = it.next() {
            if escaped {
                out.push(c);
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == q {
                return Ok(out);
            } else {
                out.push(c);
            }
        }
        Err(EditorError::InvalidScriptlet("unterminated string literal".to_string()))
    };

    let name = read_quoted(&mut chars, quote)?;
    let mut args = Vec::new();
    loop {
        skip_ws(&mut chars);
        match chars.peek().copied() {
            None => break,
            Some(',') => {
                chars.next();
                skip_ws(&mut chars);
                let next_q = chars.peek().copied().ok_or_else(|| {
                    EditorError::InvalidScriptlet("expected argument after comma".to_string())
                })?;
                if next_q != quote {
                    return Err(EditorError::InvalidScriptlet(
                        "different kinds of quotes are not allowed".to_string(),
                    ));
                }
                chars.next();
                args.push(read_quoted(&mut chars, quote)?);
            }
            Some(c) => {
                return Err(EditorError::InvalidScriptlet(format!(
                    "unexpected character '{c}'"
                )));
            }
        }
    }

    Ok(ScriptletCall { name, args })
}

/// Extensible scriptlet registry containing clean-room user-registered handlers.
#[derive(Debug, Default)]
pub struct ScriptletRegistry {
    handlers: HashMap<String, String>,
}

impl ScriptletRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, name: impl Into<String>, js_fn_body: impl Into<String>) {
        self.handlers.insert(name.into(), js_fn_body.into());
    }

    /// Wraps a scriptlet invocation in the SieveWire runtime envelope.
    /// Emits `ruleText` and `verbose:true` only when `dev_flags & DMF_SCRIPTLETS_DEBUG (2)` is set.
    pub fn render_invocation(&self, call: &ScriptletCall, rule_text: &str, dev_flags: u32) -> Option<String> {
        let fn_body = self.handlers.get(&call.name)?;
        let verbose = (dev_flags & developer_mode_flags::DMF_SCRIPTLETS_DEBUG) != 0;
        let args_json = serde_json::to_string(&call.args).unwrap_or_else(|_| "[]".to_string());
        let rule_field = if verbose {
            format!(",ruleText:{}", serde_json::to_string(rule_text).unwrap_or_default())
        } else {
            String::new()
        };
        Some(format!(
            "({fn_body})({{api:api,name:{},engine:\"sievewire\",version:\"0.1.0\",verbose:{verbose}{rule_field}}},{args_json});\n",
            serde_json::to_string(&call.name).unwrap_or_default()
        ))
    }
}

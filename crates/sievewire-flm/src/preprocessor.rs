//! Filter list preprocessor: `!#if` / `!#else` / `!#endif` boolean expression parser,
//! `!#include` origin/scheme/cycle guard, non-filter magic sniffer, and metadata extraction
//! (specs/06 §6.1–6.2).

use std::collections::HashSet;

use url::{Origin, Url};

use crate::constants::{MAX_FILTERLIST_BYTES, MAX_INCLUDE_DEPTH};
use crate::error::{FlmError, ParserError};

/// Metadata header values parsed from standard `! Key: Value` comments.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FilterHeaderMetadata {
    pub title: Option<String>,
    pub description: Option<String>,
    pub version: Option<String>,
    pub homepage: Option<String>,
    pub license: Option<String>,
    pub checksum: Option<String>,
    pub time_updated: Option<String>,
    pub diff_path: Option<String>,
    pub expires_seconds: Option<i64>,
}

/// Sniffs downloaded bytes to reject HTML error pages, XML, JSON, PDF, or binary images
/// accidentally served in place of a filter list (specs/06 §4).
pub fn sniff_is_likely_filter(bytes: &[u8]) -> Result<(), FlmError> {
    if bytes.is_empty() {
        return Err(FlmError::FilterParser(ParserError::NoContent));
    }
    if bytes.len() > MAX_FILTERLIST_BYTES {
        return Err(FlmError::SizeLimitExceeded {
            max: MAX_FILTERLIST_BYTES,
            actual: bytes.len(),
        });
    }

    // Binary magic headers
    const PNG_MAGIC: &[u8] = b"\x89PNG\r\n\x1a\n";
    const GIF87_MAGIC: &[u8] = b"GIF87a";
    const GIF89_MAGIC: &[u8] = b"GIF89a";
    const PDF_MAGIC: &[u8] = b"%PDF-";
    const JPEG_MAGIC: &[u8] = b"\xFF\xD8\xFF";
    const ZIP_MAGIC: &[u8] = b"PK\x03\x04";

    for (magic, label) in [
        (PNG_MAGIC, "PNG image"),
        (GIF87_MAGIC, "GIF87a image"),
        (GIF89_MAGIC, "GIF89a image"),
        (PDF_MAGIC, "PDF document"),
        (JPEG_MAGIC, "JPEG image"),
        (ZIP_MAGIC, "ZIP archive"),
    ] {
        if bytes.starts_with(magic) {
            return Err(FlmError::FilterContentIsLikelyNotAFilter {
                reason: format!("Detected {label} magic bytes"),
            });
        }
    }

    // Reject NUL bytes (binary payload)
    if bytes.iter().take(512).any(|&b| b == 0) {
        return Err(FlmError::FilterContentIsLikelyNotAFilter {
            reason: "Detected binary NUL bytes in filter body".to_string(),
        });
    }

    // Validate UTF-8 and inspect trimmed prefix for HTML/XML/JSON
    let text = std::str::from_utf8(bytes).map_err(|_| FlmError::FilterContentIsLikelyNotAFilter {
        reason: "Filter body is not valid UTF-8".to_string(),
    })?;
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    let lower_prefix: String = trimmed.chars().take(32).collect::<String>().to_ascii_lowercase();

    for (prefix, label) in [
        ("<!doctype", "HTML doctype"),
        ("<html", "HTML document"),
        ("<?xml", "XML document"),
        ("<head", "HTML head"),
        ("<body", "HTML body"),
    ] {
        if lower_prefix.starts_with(prefix) {
            return Err(FlmError::FilterContentIsLikelyNotAFilter {
                reason: format!("Detected {label}"),
            });
        }
    }

    // Reject JSON object/array payloads
    if (trimmed.starts_with('{') && serde_json::from_str::<serde_json::Value>(trimmed).is_ok())
        || (trimmed.starts_with('[') && serde_json::from_str::<serde_json::Value>(trimmed).is_ok())
    {
        return Err(FlmError::FilterContentIsLikelyNotAFilter {
            reason: "Detected JSON document instead of filter rules".to_string(),
        });
    }

    Ok(())
}

/// Counts active rules matching `002-migration.sql` backfill semantics:
/// ignores blank lines, `!` comments, and `# ` header comments.
pub fn count_rules(rules_text: &str) -> i64 {
    rules_text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('!') && !line.starts_with("# "))
        .count() as i64
}

/// Returns true if the text contains any `!#if`, `!#else`, `!#endif`, or `!#include` directive.
pub fn has_directives(rules_text: &str) -> bool {
    rules_text.lines().any(|l| {
        let t = l.trim_start();
        t.starts_with("!#if ")
            || t == "!#if"
            || t == "!#else"
            || t == "!#endif"
            || t.starts_with("!#include ")
    })
}

/// Parses metadata headers from leading `! Key: Value` comment lines.
pub fn parse_header_metadata(rules_text: &str) -> FilterHeaderMetadata {
    let mut meta = FilterHeaderMetadata::default();
    for line in rules_text.lines().take(64) {
        let trimmed = line.trim();
        if !trimmed.starts_with('!') {
            continue;
        }
        let body = trimmed[1..].trim_start();
        if let Some((key, val)) = body.split_once(':') {
            let val = val.trim();
            if val.is_empty() {
                continue;
            }
            match key.trim().to_ascii_lowercase().as_str() {
                "title" => meta.title.get_or_insert_with(|| val.to_string()),
                "description" => meta.description.get_or_insert_with(|| val.to_string()),
                "version" => meta.version.get_or_insert_with(|| val.to_string()),
                "homepage" => meta.homepage.get_or_insert_with(|| val.to_string()),
                "license" => meta.license.get_or_insert_with(|| val.to_string()),
                "checksum" => meta.checksum.get_or_insert_with(|| val.to_string()),
                "timeupdated" | "last modified" => {
                    meta.time_updated.get_or_insert_with(|| val.to_string())
                }
                "diff-path" => meta.diff_path.get_or_insert_with(|| val.to_string()),
                "expires" => {
                    if let Some(secs) = parse_expires_seconds(val) {
                        meta.expires_seconds.get_or_insert(secs);
                    }
                    continue;
                }
                _ => continue,
            };
        }
    }
    meta
}

/// Parses `! Expires:` values with `days`/`hours`/`minutes`/`seconds` units.
pub fn parse_expires_seconds(raw: &str) -> Option<i64> {
    let mut parts = raw.split_whitespace();
    let num: i64 = parts.next()?.parse().ok()?;
    if num <= 0 {
        return None;
    }
    let unit = parts.next().unwrap_or("days").to_ascii_lowercase();
    let multiplier = match unit.as_str() {
        "days" | "day" | "d" => 86_400,
        "hours" | "hour" | "hrs" | "hr" | "h" => 3_600,
        "minutes" | "minute" | "min" | "m" => 60,
        "seconds" | "second" | "sec" | "s" => 1,
        _ => return None,
    };
    num.checked_mul(multiplier)
}

// ---------------------------------------------------------------------------
// Recursive-descent `!#if` boolean expression parser (specs/06 §6.2)
// Grammar:
//   expr     := or_expr
//   or_expr  := and_expr ("||" and_expr)*
//   and_expr := not_expr ("&&" not_expr)*
//   not_expr := "!" not_expr | atom
//   atom     := "true" | "false" | "(" expr ")" | IDENT
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    LParen,
    RParen,
    Not,
    And,
    Or,
    Ident(String),
}

fn tokenize_bool_expr(expr: &str, line: usize) -> Result<Vec<Token>, ParserError> {
    let mut tokens = Vec::new();
    let bytes = expr.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let ch = bytes[i] as char;
        if ch.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        match ch {
            '(' => {
                tokens.push(Token::LParen);
                i += 1;
            }
            ')' => {
                tokens.push(Token::RParen);
                i += 1;
            }
            '!' => {
                tokens.push(Token::Not);
                i += 1;
            }
            '&' => {
                if bytes.get(i + 1) == Some(&b'&') {
                    tokens.push(Token::And);
                    i += 2;
                } else {
                    return Err(ParserError::InvalidBooleanExpression {
                        line,
                        expr: expr.to_string(),
                    });
                }
            }
            '|' => {
                if bytes.get(i + 1) == Some(&b'|') {
                    tokens.push(Token::Or);
                    i += 2;
                } else {
                    return Err(ParserError::InvalidBooleanExpression {
                        line,
                        expr: expr.to_string(),
                    });
                }
            }
            c if c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' => {
                let start = i;
                while i < bytes.len() {
                    let b = bytes[i] as char;
                    if b.is_ascii_alphanumeric() || b == '_' || b == '-' || b == '.' {
                        i += 1;
                    } else {
                        break;
                    }
                }
                tokens.push(Token::Ident(expr[start..i].to_string()));
            }
            _ => {
                return Err(ParserError::InvalidBooleanExpression {
                    line,
                    expr: expr.to_string(),
                });
            }
        }
    }

    Ok(tokens)
}

struct BoolParser<'a> {
    tokens: &'a [Token],
    pos: usize,
    constants: &'a HashSet<String>,
    line: usize,
    raw: &'a str,
}

impl<'a> BoolParser<'a> {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn err(&self) -> ParserError {
        ParserError::InvalidBooleanExpression {
            line: self.line,
            expr: self.raw.to_string(),
        }
    }

    fn parse_or(&mut self) -> Result<bool, ParserError> {
        let mut lhs = self.parse_and()?;
        while matches!(self.peek(), Some(Token::Or)) {
            self.pos += 1;
            let rhs = self.parse_and()?;
            lhs = lhs || rhs;
        }
        Ok(lhs)
    }

    fn parse_and(&mut self) -> Result<bool, ParserError> {
        let mut lhs = self.parse_not()?;
        while matches!(self.peek(), Some(Token::And)) {
            self.pos += 1;
            let rhs = self.parse_not()?;
            lhs = lhs && rhs;
        }
        Ok(lhs)
    }

    fn parse_not(&mut self) -> Result<bool, ParserError> {
        if matches!(self.peek(), Some(Token::Not)) {
            self.pos += 1;
            Ok(!self.parse_not()?)
        } else {
            self.parse_atom()
        }
    }

    fn parse_atom(&mut self) -> Result<bool, ParserError> {
        match self.peek().cloned() {
            Some(Token::LParen) => {
                self.pos += 1;
                let value = self.parse_or()?;
                if !matches!(self.peek(), Some(Token::RParen)) {
                    return Err(self.err());
                }
                self.pos += 1;
                Ok(value)
            }
            Some(Token::Ident(name)) => {
                self.pos += 1;
                match name.as_str() {
                    "true" => Ok(true),
                    "false" => Ok(false),
                    ident => Ok(self.constants.contains(ident)),
                }
            }
            _ => Err(self.err()),
        }
    }
}

/// Evaluates a `!#if` boolean expression against a set of defined constants.
pub fn eval_if_expression(
    expr: &str,
    constants: &HashSet<String>,
    line: usize,
) -> Result<bool, ParserError> {
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return Err(ParserError::EmptyIf { line });
    }
    let tokens = tokenize_bool_expr(trimmed, line)?;
    let mut parser = BoolParser {
        tokens: &tokens,
        pos: 0,
        constants,
        line,
        raw: trimmed,
    };
    let result = parser.parse_or()?;
    if parser.pos != tokens.len() {
        return Err(ParserError::InvalidBooleanExpression {
            line,
            expr: trimmed.to_string(),
        });
    }
    Ok(result)
}

// ---------------------------------------------------------------------------
// `!#include` guard & conditional directive processor
// ---------------------------------------------------------------------------

/// Validates and resolves an `!#include` target against `root_url`.
/// Enforces:
/// - `file://` may only be included from another `file://` root URL.
/// - Included URL must share the exact same origin as the root URL.
/// - Self-inclusion (`resolved == root_url`) is rejected.
pub fn validate_include_url(root_url: &str, include_url: &str) -> Result<Url, ParserError> {
    let root = Url::parse(root_url).map_err(|e| ParserError::InvalidUrl {
        url: root_url.to_string(),
        reason: e.to_string(),
    })?;
    let resolved = root
        .join(include_url.trim())
        .map_err(|e| ParserError::InvalidUrl {
            url: include_url.to_string(),
            reason: e.to_string(),
        })?;

    if resolved.scheme() == "file" && root.scheme() != "file" {
        return Err(ParserError::SchemeIsIncorrect {
            reason: r#""file" scheme can be included only from "file" scheme"#.to_string(),
        });
    }

    if root.scheme() != "file" {
        let root_origin = root.origin();
        let inc_origin = resolved.origin();
        if !matches!(root_origin, Origin::Tuple(..)) || root_origin != inc_origin {
            return Err(ParserError::CrossOriginInclude {
                include_url: resolved.to_string(),
            });
        }
    }

    if resolved == root {
        return Err(ParserError::RecursiveInclusion {
            url: resolved.to_string(),
        });
    }

    Ok(resolved)
}

/// Output produced by preprocessing a filter list and its `!#include` bodies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreprocessedFilter {
    pub rules_text: String,
    pub includes: Vec<(String, String)>,
}

#[derive(Debug, Clone, Copy)]
struct IfFrame {
    parent_active: bool,
    branch_active: bool,
    seen_else: bool,
}

/// Preprocesses `!#if` / `!#else` / `!#endif` and `!#include` directives using a caller-supplied
/// fetch closure. Rejects cross-origin includes, `file://` remote includes, cycles, and excessive depth.
pub fn preprocess_filter<F>(
    root_url: &str,
    body: &str,
    constants: &HashSet<String>,
    fetcher: &mut F,
) -> Result<PreprocessedFilter, ParserError>
where
    F: FnMut(&Url) -> Result<String, ParserError>,
{
    let mut visited = HashSet::new();
    visited.insert(root_url.to_string());
    let mut includes = Vec::new();
    let rules_text = preprocess_recursive(
        root_url,
        body,
        constants,
        fetcher,
        &mut visited,
        &mut includes,
        0,
    )?;
    Ok(PreprocessedFilter {
        rules_text,
        includes,
    })
}

fn preprocess_recursive<F>(
    current_url: &str,
    body: &str,
    constants: &HashSet<String>,
    fetcher: &mut F,
    visited: &mut HashSet<String>,
    includes: &mut Vec<(String, String)>,
    depth: usize,
) -> Result<String, ParserError>
where
    F: FnMut(&Url) -> Result<String, ParserError>,
{
    let mut out = Vec::new();
    let mut stack: Vec<IfFrame> = Vec::new();

    for (idx, line) in body.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();

        if trimmed == "!#if" || trimmed.starts_with("!#if ") {
            let expr = trimmed.strip_prefix("!#if").unwrap_or("").trim();
            let parent_active = stack.last().map(|f| f.parent_active && f.branch_active).unwrap_or(true);
            let cond = if parent_active {
                eval_if_expression(expr, constants, line_no)?
            } else {
                // Still validate syntax on inactive branches to catch broken filters early
                let _ = eval_if_expression(expr, constants, line_no)?;
                false
            };
            stack.push(IfFrame {
                parent_active,
                branch_active: cond,
                seen_else: false,
            });
            continue;
        }

        if trimmed == "!#else" {
            let frame = stack.last_mut().ok_or(ParserError::UnbalancedElse { line: line_no })?;
            if frame.seen_else {
                return Err(ParserError::UnbalancedElse { line: line_no });
            }
            frame.seen_else = true;
            frame.branch_active = !frame.branch_active;
            continue;
        }

        if trimmed == "!#endif" {
            if stack.pop().is_none() {
                return Err(ParserError::UnbalancedEndIf { line: line_no });
            }
            continue;
        }

        let active = stack.last().map(|f| f.parent_active && f.branch_active).unwrap_or(true);
        if !active {
            continue;
        }

        if let Some(target) = trimmed.strip_prefix("!#include ") {
            let resolved = validate_include_url(current_url, target)?;
            let resolved_str = resolved.to_string();
            if depth + 1 > MAX_INCLUDE_DEPTH {
                return Err(ParserError::IncludeDepthExceeded {
                    url: resolved_str,
                    max_depth: MAX_INCLUDE_DEPTH,
                });
            }
            if visited.contains(&resolved_str) {
                return Err(ParserError::RecursiveInclusion { url: resolved_str });
            }
            let inc_body = fetcher(&resolved)?;
            visited.insert(resolved_str.clone());
            let expanded = preprocess_recursive(
                &resolved_str,
                &inc_body,
                constants,
                fetcher,
                visited,
                includes,
                depth + 1,
            )?;
            visited.remove(&resolved_str);
            includes.push((resolved_str, inc_body));
            out.push(expanded);
            continue;
        }

        out.push(line.to_string());
    }

    if !stack.is_empty() {
        return Err(ParserError::UnbalancedIf);
    }

    Ok(out.join("\n"))
}

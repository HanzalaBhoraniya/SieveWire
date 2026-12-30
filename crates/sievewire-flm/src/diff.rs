//! Differential filter updater: `diff` directive parser, relative `Diff-Path` URL resolver,
//! and RCS line-based `a`/`d` patch applier with checksum verification (specs/06 §6.1).

use url::Url;

use crate::error::ParserError;
use crate::integrity::{blake3_hex, constant_time_eq};

/// Parsed header directives for a filter `.patch` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffDirective {
    pub name: String,
    pub checksum: Option<String>,
    pub expected_lines: Option<usize>,
}

/// Resolves a relative `Diff-Path` / `next_path` against a filter's `download_url`.
pub fn resolve_diff_url(download_url: &str, next_path: &str) -> Result<Url, ParserError> {
    let base = Url::parse(download_url).map_err(|e| ParserError::InvalidUrl {
        url: download_url.to_string(),
        reason: e.to_string(),
    })?;
    base.join(next_path.trim()).map_err(|e| ParserError::InvalidUrl {
        url: next_path.to_string(),
        reason: e.to_string(),
    })
}

/// Parses a `diff` header line like:
/// `diff name:1-s-1792059013-3600.patch checksum:<hex64> lines:4`
/// and splits it from the patch body lines.
pub fn parse_diff_patch(patch_text: &str) -> Result<(DiffDirective, Vec<&str>), ParserError> {
    let mut lines = patch_text.lines();
    let header = lines
        .next()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .ok_or_else(|| ParserError::BrokenPatch {
            reason: "Patch is empty".to_string(),
        })?;

    if !header.starts_with("diff ") {
        return Err(ParserError::BrokenPatch {
            reason: "Missing leading 'diff' directive".to_string(),
        });
    }

    let mut name: Option<String> = None;
    let mut checksum: Option<String> = None;
    let mut expected_lines: Option<usize> = None;

    for token in header.split_whitespace().skip(1) {
        if let Some(v) = token.strip_prefix("name:") {
            if !v.is_empty() {
                name = Some(v.to_string());
            }
        } else if let Some(v) = token.strip_prefix("checksum:") {
            if !v.is_empty() {
                checksum = Some(v.to_ascii_lowercase());
            }
        } else if let Some(v) = token.strip_prefix("lines:") {
            let n = v.parse::<usize>().map_err(|_| ParserError::BrokenPatch {
                reason: format!("Invalid lines count: {v}"),
            })?;
            expected_lines = Some(n);
        }
    }

    let name = name.ok_or_else(|| ParserError::BrokenPatch {
        reason: "Missing required name: token in diff header".to_string(),
    })?;

    let body: Vec<&str> = lines.collect();
    if let Some(expected) = expected_lines {
        if body.len() != expected {
            return Err(ParserError::BrokenPatch {
                reason: format!(
                    "Patch line count mismatch: header lines:{expected}, actual {}",
                    body.len()
                ),
            });
        }
    }

    Ok((
        DiffDirective {
            name,
            checksum,
            expected_lines,
        },
        body,
    ))
}

#[derive(Debug)]
enum EditOp {
    Delete { start_line: usize, count: usize },
    Add { after_line: usize, lines: Vec<String> },
}

fn parse_rcs_command(cmd: &str) -> Result<(char, usize, usize), ParserError> {
    let mut chars = cmd.chars();
    let op = chars.next().ok_or_else(|| ParserError::BrokenPatch {
        reason: "Empty RCS edit command".to_string(),
    })?;
    if op != 'a' && op != 'd' {
        return Err(ParserError::BrokenPatch {
            reason: format!("Unsupported RCS command '{op}' in '{cmd}'"),
        });
    }
    let rest = &cmd[1..];
    let (line_s, count_s) = rest.split_once(' ').ok_or_else(|| ParserError::BrokenPatch {
        reason: format!("Malformed RCS command '{cmd}'"),
    })?;
    let line = line_s.parse::<usize>().map_err(|_| ParserError::BrokenPatch {
        reason: format!("Invalid line number in '{cmd}'"),
    })?;
    let count = count_s.parse::<usize>().map_err(|_| ParserError::BrokenPatch {
        reason: format!("Invalid line count in '{cmd}'"),
    })?;
    Ok((op, line, count))
}

/// Applies an RCS-style `a`/`d` line patch to `base_text`.
/// If the patch directive includes `checksum:<blake3_hex>`, verifies the resulting text's
/// unkeyed BLAKE3 hash before returning.
pub fn apply_rcs_diff(base_text: &str, patch_text: &str) -> Result<String, ParserError> {
    let (directive, body) = parse_diff_patch(patch_text)?;
    let had_trailing_nl = base_text.ends_with('\n');
    let sep = if base_text.contains("\r\n") { "\r\n" } else { "\n" };
    let base_lines: Vec<String> = base_text.lines().map(ToOwned::to_owned).collect();

    let mut ops = Vec::new();
    let mut i = 0;
    while i < body.len() {
        let cmd = body[i].trim();
        if cmd.is_empty() {
            i += 1;
            continue;
        }
        let (op, line, count) = parse_rcs_command(cmd)?;
        i += 1;
        match op {
            'd' => {
                if count == 0 || line == 0 {
                    return Err(ParserError::DiffLineOutOfBounds {
                        requested: line,
                        available: base_lines.len(),
                    });
                }
                let last = line
                    .checked_add(count - 1)
                    .ok_or_else(|| ParserError::BrokenPatch {
                        reason: "RCS delete range overflow".to_string(),
                    })?;
                if last > base_lines.len() {
                    return Err(ParserError::DiffLineOutOfBounds {
                        requested: last,
                        available: base_lines.len(),
                    });
                }
                ops.push(EditOp::Delete {
                    start_line: line,
                    count,
                });
            }
            'a' => {
                if line > base_lines.len() {
                    return Err(ParserError::DiffLineOutOfBounds {
                        requested: line,
                        available: base_lines.len(),
                    });
                }
                let end = i.checked_add(count).ok_or_else(|| ParserError::BrokenPatch {
                    reason: "RCS add count overflow".to_string(),
                })?;
                if end > body.len() {
                    return Err(ParserError::BrokenPatch {
                        reason: format!("Patch truncated while reading {count} added lines"),
                    });
                }
                let added = body[i..end]
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect();
                i = end;
                ops.push(EditOp::Add {
                    after_line: line,
                    lines: added,
                });
            }
            _ => unreachable!(),
        }
    }

    // Validate strict ascending base-line ordering before reversing.
    let op_line = |e: &EditOp| match e {
        EditOp::Delete { start_line, .. } => *start_line,
        EditOp::Add { after_line, .. } => *after_line,
    };
    if ops.windows(2).any(|w| op_line(&w[0]) > op_line(&w[1])) {
        return Err(ParserError::BrokenPatch {
            reason: "RCS edit commands must be in ascending line order".to_string(),
        });
    }

    // Apply edits onto base lines (RCS diffs target base line indices; apply in reverse order).
    let mut result = base_lines;
    for edit in ops.into_iter().rev() {
        match edit {
            EditOp::Delete { start_line, count } => {
                let start_idx = start_line - 1;
                result.drain(start_idx..start_idx + count);
            }
            EditOp::Add { after_line, lines } => {
                result.splice(after_line..after_line, lines);
            }
        }
    }

    let mut output = result.join(sep);
    if had_trailing_nl {
        output.push_str(sep);
    }
    if let Some(expected_hash) = directive.checksum {
        let actual_hash = blake3_hex(&output);
        if !constant_time_eq(&actual_hash, &expected_hash) {
            return Err(ParserError::InvalidChecksum {
                given: actual_hash,
                expected: expected_hash,
            });
        }
    }

    Ok(output)
}

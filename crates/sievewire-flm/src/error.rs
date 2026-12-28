//! Structured error types for `sievewire-flm` (specs/06 §6.1–6.2).

use thiserror::Error;

/// Filter parser errors covering `!#if`, `!#include`, and diff directives.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ParserError {
    #[error("Empty !#if directive at line {line}")]
    EmptyIf { line: usize },
    #[error("Unbalanced !#else directive at line {line}")]
    UnbalancedElse { line: usize },
    #[error("Unbalanced !#endif directive at line {line}")]
    UnbalancedEndIf { line: usize },
    #[error("Unbalanced !#if directive")]
    UnbalancedIf,
    #[error("Recursive !#include detected for {url}")]
    RecursiveInclusion { url: String },
    #[error("Maximum !#include depth ({max_depth}) exceeded for {url}")]
    IncludeDepthExceeded { url: String, max_depth: usize },
    #[error("Directive parser stack corrupted")]
    StackIsCorrupted,
    #[error("Invalid boolean expression at line {line}: {expr}")]
    InvalidBooleanExpression { line: usize, expr: String },
    #[error("Filter content is empty")]
    NoContent,
    #[error("Scheme is incorrect: {reason}")]
    SchemeIsIncorrect { reason: String },
    #[error("Included filter must have the same origin as the root filter: {include_url}")]
    CrossOriginInclude { include_url: String },
    #[error("Invalid URL: {url} ({reason})")]
    InvalidUrl { url: String, reason: String },
    #[error("Invalid checksum given: {given}, expected: {expected}")]
    InvalidChecksum { given: String, expected: String },
    #[error("Patch is broken: {reason}")]
    BrokenPatch { reason: String },
    #[error("Wrong diff. Requested base file line {requested}, but base only has {available} lines")]
    DiffLineOutOfBounds { requested: usize, available: usize },
}

/// Outer FLM error codes mirroring specs/06 §2.4.
#[derive(Debug, Error)]
pub enum FlmError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("Filter content is likely not a filter (code 14): {reason}")]
    FilterContentIsLikelyNotAFilter { reason: String },

    #[error("Filter parser error (code 15): {0}")]
    FilterParser(#[from] ParserError),

    #[error("Required field is empty (code 16): {field}")]
    FieldIsEmpty { field: &'static str },

    #[error("Entity not found (code 6): {0}")]
    EntityNotFound(String),

    #[error("Filter integrity check failed (code 20) for filter_id={filter_id}: {reason}")]
    FilterIntegrityCheckFailed { filter_id: i32, reason: String },

    #[error("Filterlist exceeds maximum allowed size ({max} bytes): got {actual}")]
    SizeLimitExceeded { max: usize, actual: usize },

    #[error("Other error: {0}")]
    Other(String),
}

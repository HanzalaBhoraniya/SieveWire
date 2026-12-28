//! Shared reserved Filter IDs and FLM constants (specs/06 §6.1–6.2).

/// Current SQLite schema version tracked in `metadata.schema_version`.
pub const SCHEMA_VERSION: i64 = 7;

/// Reserved filter ID for user custom rules (`INT32_MIN`).
pub const USER_FILTER_ID: i32 = i32::MIN; // -2_147_483_648

/// Reserved filter ID for the global allowlist rule store.
pub const ALLOWLIST_FILTER_ID: i32 = i32::MIN + 1;

/// Reserved group ID for custom user filters (`INT32_MIN`).
pub const CUSTOM_GROUP_ID: i32 = i32::MIN; // -2_147_483_648

/// Reserved group ID for special built-in groups.
pub const SPECIAL_GROUP_ID: i32 = 0;

/// Starting filter ID allocated for custom subscribed filter lists.
pub const CUSTOM_FILTERS_START_ID: i32 = -2_000_000_000;

/// Default custom filter increment stored in `metadata.custom_filter_increment`.
pub const DEFAULT_CUSTOM_FILTER_INCREMENT: i64 = -10_000;

/// Default expiration period for standard filters (12 hours in seconds).
pub const DEFAULT_EXPIRES_SEC: i64 = 43_200;

/// Hard size limit for a fetched filterlist body (`50 MiB`).
pub const MAX_FILTERLIST_BYTES: usize = 52_428_800;

/// Default max nesting depth for `!#include` expansion.
pub const MAX_INCLUDE_DEPTH: usize = 8;

/// BLAKE3 `derive_key` domain separation context for SieveWire FLM integrity signatures.
pub const INTEGRITY_DERIVE_CONTEXT: &str = "sievewire-flm integrity signature v1";

/// Prefix domain tag used when signing `metadata.filter_count_signature`.
pub const FILTER_COUNT_SIGN_PREFIX: &[u8] = b"filter_count:";

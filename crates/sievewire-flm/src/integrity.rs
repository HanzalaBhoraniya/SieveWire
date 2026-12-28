//! BLAKE3 hashing and keyed integrity signature engine (specs/06 §6.1).
//!
//! Zero hardcoded keys or passphrases are compiled into this crate; callers
//! either supply a runtime secret key or generate one with `generate_random_key()`.

use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::constants::{FILTER_COUNT_SIGN_PREFIX, INTEGRITY_DERIVE_CONTEXT};
use crate::error::FlmError;

/// Computes the unkeyed BLAKE3 hash of UTF-8 text as 64 lowercase hex characters.
/// Used for `rules_list.text_hash` and `filter_includes.body_hash`.
pub fn blake3_hex(text: &str) -> String {
    blake3::hash(text.as_bytes()).to_hex().to_string()
}

/// Generates a 256-bit CSPRNG integrity key encoded as 64 lowercase hex characters.
pub fn generate_random_key() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Derives the 32-byte keyed BLAKE3 signing key from caller-supplied key material.
pub fn derive_integrity_key(integrity_key: &str) -> Result<[u8; 32], FlmError> {
    if integrity_key.is_empty() {
        return Err(FlmError::FieldIsEmpty {
            field: "integrity_key",
        });
    }
    Ok(blake3::derive_key(
        INTEGRITY_DERIVE_CONTEXT,
        integrity_key.as_bytes(),
    ))
}

/// Signs the total row count of the `filter` table:
/// `BLAKE3::keyed_hash(dk, b"filter_count:" || count.to_le_bytes())`.
pub fn sign_filter_count(derived_key: &[u8; 32], filter_count: u64) -> String {
    let mut hasher = blake3::Hasher::new_keyed(derived_key);
    hasher.update(FILTER_COUNT_SIGN_PREFIX);
    hasher.update(&filter_count.to_le_bytes());
    hasher.finalize().to_hex().to_string()
}

/// Shared signer for `rules_list.integrity_signature` and `filter_includes.integrity_signature`:
/// `BLAKE3::keyed_hash(dk, filter_id.to_le_bytes() || utf8_bytes)`.
pub fn sign_filter_text(derived_key: &[u8; 32], filter_id: i32, text: &str) -> String {
    let mut hasher = blake3::Hasher::new_keyed(derived_key);
    hasher.update(&filter_id.to_le_bytes());
    hasher.update(text.as_bytes());
    hasher.finalize().to_hex().to_string()
}

/// Canonical `filter` row metadata passed to `sign_filter_metadata`.
/// Uses the exact byte-framing structure documented in specs/06 §2.4:
/// `i32_le(filter_id) || (u64_le(len)+title) || (u64_le(len)+download_url) ||`
/// `u8(is_enabled) || u8(is_installed) || u8(is_trusted) ||`
/// `(u64_le(len)+version) || u64_le(last_update_time) || u64_le(last_download_time) || i32_le(group_id)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterMetadataSignInput<'a> {
    pub filter_id: i32,
    pub group_id: i32,
    pub title: &'a str,
    pub download_url: &'a str,
    pub version: &'a str,
    pub is_enabled: bool,
    pub is_installed: bool,
    pub is_trusted: bool,
    pub last_update_time: u64,
    pub last_download_time: u64,
}

fn update_len_prefixed(hasher: &mut blake3::Hasher, s: &str) {
    let bytes = s.as_bytes();
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

/// Computes the canonical keyed BLAKE3 signature for a `filter` table row.
pub fn sign_filter_metadata(derived_key: &[u8; 32], meta: &FilterMetadataSignInput<'_>) -> String {
    let mut hasher = blake3::Hasher::new_keyed(derived_key);
    hasher.update(&meta.filter_id.to_le_bytes());
    update_len_prefixed(&mut hasher, meta.title);
    update_len_prefixed(&mut hasher, meta.download_url);
    hasher.update(&[
        u8::from(meta.is_enabled),
        u8::from(meta.is_installed),
        u8::from(meta.is_trusted),
    ]);
    update_len_prefixed(&mut hasher, meta.version);
    hasher.update(&meta.last_update_time.to_le_bytes());
    hasher.update(&meta.last_download_time.to_le_bytes());
    hasher.update(&meta.group_id.to_le_bytes());
    hasher.finalize().to_hex().to_string()
}

/// Constant-time comparison of two hex signature strings.
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Structured integrity mismatch entry reported by `verify_integrity()`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IntegrityMismatch {
    pub table: String,
    pub filter_id: i32,
    pub field: String,
    pub expected: String,
    pub actual: Option<String>,
}

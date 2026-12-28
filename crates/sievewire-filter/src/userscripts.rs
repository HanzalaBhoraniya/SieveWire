//! Userscripts metadata parser (28 `@` directives), `@match`/`@include`/`@exclude` veto,
//! `gm_values` SQLite store (7 CRUD ops), `@grant` permission map (12 grants),
//! `@connect` suffix validator, `GM_xmlhttpRequest` header filter (`10+2` req, `6` CORS resp),
//! and HMAC-SHA256 `ust` token authorizer (`specs/04` §4.6).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

use hmac::{Hmac, Mac};
use rusqlite::{params, Connection, OptionalExtension};
use sha2::Sha256;
use thiserror::Error;
use url::Url;

type HmacSha256 = Hmac<Sha256>;

/// Default `GM_xmlhttpRequest` timeout in seconds (`0x3c = 60 s`).
pub const GM_XHR_DEFAULT_TIMEOUT_SECS: u64 = 60;

/// Exact 10 forbidden `GM_xmlhttpRequest` request header names (`specs/04` §4.6 §2.4).
pub const FORBIDDEN_XHR_HEADERS: [&str; 10] = [
    "accept-charset",
    "access-control-request-headers",
    "cookie2",
    "date",
    "dnt",
    "expect",
    "keep-alive",
    "te",
    "trailer",
    "via",
];

/// Exact 2 forbidden `GM_xmlhttpRequest` request header prefixes.
pub const FORBIDDEN_XHR_PREFIXES: [&str; 2] = ["proxy-", "sec-"];

/// Exact 6 stripped CORS response headers from `GM_xmlhttpRequest`.
pub const STRIPPED_CORS_RESPONSE_HEADERS: [&str; 6] = [
    "access-control-allow-origin",
    "access-control-allow-credentials",
    "access-control-allow-headers",
    "access-control-allow-methods",
    "access-control-max-age",
    "access-control-expose-headers",
];

/// All 28 supported userscript `@` metadata directives (`specs/04` §4.6 §2.5).
pub const SUPPORTED_DIRECTIVES: [&str; 28] = [
    "name",
    "namespace",
    "description",
    "version",
    "match",
    "include",
    "exclude",
    "grant",
    "connect",
    "require",
    "resource",
    "downloadURL",
    "updateURL",
    "supportURL",
    "homepageURL",
    "homepage",
    "website",
    "source",
    "run-at",
    "noframes",
    "icon",
    "iconURL",
    "defaulticon",
    "icon64",
    "icon64URL",
    "preprocessor",
    "var",
    "advanced",
];

/// Exact 12 route -> required `@grant` permission mappings (`specs/04` §4.6 §2.3).
pub const ROUTE_GRANT_MAP: [(&str, &str); 12] = [
    ("add", "ADG_addRule"),
    ("remove", "ADG_removeRule"),
    ("notblock", "ADG_temporaryDontBlock"),
    ("is-filtered", "ADG_isFiltered"),
    ("change-filtering-state", "ADG_changeFilteringState"),
    ("send-abuse", "ADG_sendAbuse"),
    ("gm-set-value", "GM_setValue"),
    ("gm-delete-value", "GM_deleteValue"),
    ("gm-xml-http-request", "GM_xmlhttpRequest"),
    ("gm-get-value", "GM_getValue"),
    ("gm-list-value", "GM_listValues"),
    ("ping", ""),
];

/// Verbatim `gm_values` SQLite DDL (`specs/04` §4.6 §2.1).
pub const GM_VALUES_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS gm_values (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name VARCHAR(255),
    key VARCHAR(255),
    val TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_gm_values_name_key ON gm_values (name, key);
"#;

/// Storage result code matching `AGBGMResult` (`0..4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GmResult {
    Ok = 0,
    EmptyNameOrKey = 1,
    NoKeyInDb = 2,
    GrantsError = 3,
    OtherError = 4,
}

#[derive(Debug, Error)]
pub enum UserscriptError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("Empty userscript name or key")]
    EmptyNameOrKey,
    #[error("Key not found in gm_values")]
    NoKeyInDb,
}

/// Parsed userscript metadata block supporting all 28 `@` directives.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserscriptMeta {
    pub name: String,
    pub namespace: Option<String>,
    pub description: Option<String>,
    pub version: Option<String>,
    pub matches: Vec<String>,
    pub includes: Vec<String>,
    pub excludes: Vec<String>,
    pub grants: Vec<String>,
    pub connects: Vec<String>,
    pub requires: Vec<String>,
    pub resources: Vec<String>,
    pub run_at: Option<String>,
    pub noframes: bool,
    pub enabled: bool,
    pub extra_directives: BTreeMap<String, Vec<String>>,
}

/// Parses a `==UserScript==` ... `==/UserScript==` metadata block.
pub fn parse_userscript_metadata(source: &str) -> UserscriptMeta {
    let mut meta = UserscriptMeta {
        enabled: true,
        ..Default::default()
    };
    let mut in_block = false;

    for raw in source.lines() {
        let line = raw.trim();
        if line.contains("==UserScript==") || line.contains("==UserStyle==") {
            in_block = true;
            continue;
        }
        if line.contains("==/UserScript==") || line.contains("==/UserStyle==") {
            break;
        }
        if !in_block {
            continue;
        }
        let body = line.trim_start_matches("//").trim_start_matches('*').trim();
        let Some(after_at) = body.strip_prefix('@') else {
            continue;
        };
        let (key, val) = match after_at.split_once(char::is_whitespace) {
            Some((k, v)) => (k.trim(), v.trim()),
            None => (after_at.trim(), ""),
        };

        if !SUPPORTED_DIRECTIVES.contains(&key) {
            continue;
        }

        match key {
            "name" => meta.name = val.to_string(),
            "namespace" => meta.namespace = Some(val.to_string()),
            "description" => meta.description = Some(val.to_string()),
            "version" => meta.version = Some(val.to_string()),
            "match" => meta.matches.push(val.to_string()),
            "include" => meta.includes.push(val.to_string()),
            "exclude" => meta.excludes.push(val.to_string()),
            "grant" => meta.grants.push(val.to_string()),
            "connect" => meta.connects.push(val.to_string()),
            "require" => meta.requires.push(val.to_string()),
            "resource" => meta.resources.push(val.to_string()),
            "run-at" => meta.run_at = Some(val.to_string()),
            "noframes" => meta.noframes = true,
            other => {
                meta.extra_directives
                    .entry(other.to_string())
                    .or_default()
                    .push(val.to_string());
            }
        }
    }

    meta
}

/// Evaluates whether a userscript runs on `url`:
/// `enabled && (any @include || any @match) && !any @exclude` (`@exclude` always vetoes!).
pub fn userscript_matches_url(meta: &UserscriptMeta, url: &str) -> bool {
    if !meta.enabled {
        return false;
    }
    let included = meta.includes.iter().any(|p| glob_match(p, url))
        || meta.matches.iter().any(|p| glob_match(p, url));
    if !included {
        return false;
    }
    !meta.excludes.iter().any(|p| glob_match(p, url))
}

fn glob_match(pattern: &str, text: &str) -> bool {
    if pattern.len() >= 2 && pattern.starts_with('/') && pattern.ends_with('/') {
        return regex::Regex::new(&pattern[1..pattern.len() - 1])
            .map(|re| re.is_match(text))
            .unwrap_or(false);
    }
    let mut parts = pattern.split('*');
    let Some(first) = parts.next() else {
        return true;
    };
    let mut rest = text;
    if !first.is_empty() {
        let Some(after) = rest.strip_prefix(first) else {
            return false;
        };
        rest = after;
    }
    let mut last_part = "";
    let mut has_star = false;
    for part in parts {
        has_star = true;
        if part.is_empty() {
            last_part = "";
            continue;
        }
        if let Some(idx) = rest.find(part) {
            rest = &rest[idx + part.len()..];
            last_part = part;
        } else {
            return false;
        }
    }
    if !has_star {
        rest.is_empty()
    } else if last_part.is_empty() {
        true
    } else {
        text.ends_with(last_part)
    }
}

/// Checks whether a userscript possesses the required `@grant` for a Browser API route.
pub fn is_route_granted(meta: &UserscriptMeta, route: &str) -> bool {
    let Some((_, required_grant)) = ROUTE_GRANT_MAP.iter().find(|(r, _)| *r == route) else {
        return false;
    };
    if required_grant.is_empty() {
        return true;
    }
    meta.grants.iter().any(|g| g == required_grant)
}

/// Validates a `GM_xmlhttpRequest` target host against `@connect` rules:
/// `*`, `self`, `host:<ip/domain>`, IP literal match, or dot-prefixed subdomain suffix.
pub fn is_connect_allowed(meta: &UserscriptMeta, target_host: &str, page_host: &str) -> bool {
    let target = target_host.to_ascii_lowercase();
    let page = page_host.to_ascii_lowercase();
    let target_ip: Option<IpAddr> = target.parse().ok();

    for entry_raw in &meta.connects {
        let entry = entry_raw.trim().to_ascii_lowercase();
        if entry == "*" {
            return true;
        }
        if entry == "self" {
            if target == page {
                return true;
            }
            continue;
        }
        if let Some(exact) = entry.strip_prefix("host:") {
            if target == exact {
                return true;
            }
            continue;
        }
        if let Some(tip) = target_ip {
            if entry.parse::<IpAddr>().ok() == Some(tip) {
                return true;
            }
        } else if target == entry || target.ends_with(&format!(".{entry}")) {
            return true;
        }
    }
    false
}

/// Filters forbidden `GM_xmlhttpRequest` outgoing request headers (`10` names + `Proxy-`/`Sec-`).
/// Returns `(allowed_headers, stripped_header_names)`.
pub fn filter_xhr_request_headers(
    headers: &[(String, String)],
) -> (Vec<(String, String)>, Vec<String>) {
    let mut allowed = Vec::new();
    let mut stripped = Vec::new();

    for (name, val) in headers {
        let lower = name.to_ascii_lowercase();
        let forbidden = FORBIDDEN_XHR_HEADERS.contains(&lower.as_str())
            || FORBIDDEN_XHR_PREFIXES.iter().any(|p| lower.starts_with(p));
        if forbidden {
            stripped.push(name.clone());
        } else {
            allowed.push((name.clone(), val.clone()));
        }
    }

    (allowed, stripped)
}

/// Strips the 6 CORS response headers from a `GM_xmlhttpRequest` response.
pub fn strip_xhr_cors_response_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    headers
        .iter()
        .filter(|(k, _)| !STRIPPED_CORS_RESPONSE_HEADERS.contains(&k.to_ascii_lowercase().as_str()))
        .cloned()
        .collect()
}

/// Validates a `GM_xmlhttpRequest` target URL and returns its host.
pub fn extract_target_host(raw_url: &str) -> Option<String> {
    let parsed = Url::parse(raw_url).ok()?;
    parsed.host_str().map(|h| h.to_ascii_lowercase())
}

// ---------------------------------------------------------------------------
// HMAC-SHA256 `ust` token + `unique_name` authorizer
// ---------------------------------------------------------------------------

/// Computes a hex-encoded HMAC-SHA256 userscript token (`ust`) bound to `unique_name`.
pub fn sign_userscript_token(secret: &[u8], unique_name: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(unique_name.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// Verifies a hex-encoded HMAC-SHA256 `ust` token against `unique_name` in constant time.
pub fn verify_userscript_token(secret: &[u8], unique_name: &str, token_hex: &str) -> bool {
    let Ok(sig_bytes) = hex::decode(token_hex.trim()) else {
        return false;
    };
    let Ok(mut mac) = HmacSha256::new_from_slice(secret) else {
        return false;
    };
    mac.update(unique_name.as_bytes());
    mac.verify_slice(&sig_bytes).is_ok()
}

// ---------------------------------------------------------------------------
// `gm_values` SQLite store — exact 7 CRUD operations (specs/04 §4.6 §2.1 & §2.7)
// ---------------------------------------------------------------------------

pub struct GmStorage {
    conn: Connection,
}

impl GmStorage {
    pub fn open_in_memory() -> Result<Self, UserscriptError> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(GM_VALUES_DDL)?;
        Ok(Self { conn })
    }

    pub fn from_connection(conn: Connection) -> Result<Self, UserscriptError> {
        conn.execute_batch(GM_VALUES_DDL)?;
        Ok(Self { conn })
    }

    /// 1. `SELECT DISTINCT name FROM gm_values`
    pub fn list_userscripts(&self) -> Result<Vec<String>, UserscriptError> {
        let mut stmt = self.conn.prepare("SELECT DISTINCT name FROM gm_values ORDER BY name")?;
        let rows = stmt.query_map([], |r| r.get(0))?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// 2. Upsert `(name, key) -> val` preserving single row identity.
    pub fn set_value(&self, name: &str, key: &str, val: &str) -> Result<(), UserscriptError> {
        if name.is_empty() || key.is_empty() {
            return Err(UserscriptError::EmptyNameOrKey);
        }
        self.conn.execute(
            "INSERT OR REPLACE INTO gm_values (id, name, key, val)
             VALUES ((SELECT id FROM gm_values WHERE name = ?1 AND key = ?2), ?1, ?2, ?3)",
            params![name, key, val],
        )?;
        Ok(())
    }

    /// 3. Delete single `(name, key)` row.
    pub fn delete_value(&self, name: &str, key: &str) -> Result<(), UserscriptError> {
        if name.is_empty() || key.is_empty() {
            return Err(UserscriptError::EmptyNameOrKey);
        }
        self.conn.execute(
            "DELETE FROM gm_values WHERE name = ?1 AND key = ?2",
            params![name, key],
        )?;
        Ok(())
    }

    /// 4. Delete all rows for a userscript.
    pub fn delete_all_for_script(&self, name: &str) -> Result<(), UserscriptError> {
        self.conn
            .execute("DELETE FROM gm_values WHERE name = ?1", params![name])?;
        Ok(())
    }

    /// 5. Read value for `(name, key)` returning `NoKeyInDb` if missing.
    pub fn get_value(&self, name: &str, key: &str) -> Result<String, UserscriptError> {
        if name.is_empty() || key.is_empty() {
            return Err(UserscriptError::EmptyNameOrKey);
        }
        self.conn
            .query_row(
                "SELECT val FROM gm_values WHERE name = ?1 AND key = ?2",
                params![name, key],
                |r| r.get(0),
            )
            .optional()?
            .ok_or(UserscriptError::NoKeyInDb)
    }

    /// 6. List keys for a userscript.
    pub fn list_keys(&self, name: &str) -> Result<Vec<String>, UserscriptError> {
        let mut stmt = self
            .conn
            .prepare("SELECT key FROM gm_values WHERE name = ?1 ORDER BY key")?;
        let rows = stmt.query_map(params![name], |r| r.get(0))?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// 7. Read all `(key, val)` pairs for a userscript.
    pub fn get_all_values(&self, name: &str) -> Result<HashMap<String, String>, UserscriptError> {
        let mut stmt = self
            .conn
            .prepare("SELECT key, val FROM gm_values WHERE name = ?1")?;
        let rows = stmt.query_map(params![name], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        let mut map = HashMap::new();
        for row in rows {
            let (k, v) = row?;
            map.insert(k, v);
        }
        Ok(map)
    }

    /// Helper: returns the exact set of stored `(name, key)` count (for tests).
    pub fn row_count(&self) -> Result<usize, UserscriptError> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM gm_values", [], |r| r.get(0))?;
        Ok(count.max(0) as usize)
    }

    /// Helper: clears all stored userscript properties.
    pub fn clear_all(&self) -> Result<(), UserscriptError> {
        self.conn.execute("DELETE FROM gm_values", [])?;
        Ok(())
    }
}

/// Checks if a grant string is declared anywhere in the known grant set.
pub fn known_grants() -> HashSet<&'static str> {
    ROUTE_GRANT_MAP
        .iter()
        .map(|(_, g)| *g)
        .filter(|g| !g.is_empty())
        .collect()
}

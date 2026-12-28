//! SQLite FLM storage (`schema_version = 7`, verbatim 12-table DDL, idempotent migrations 001..007)
//! with optional BLAKE3 integrity signing and atomic diff updates (specs/06 §6.1).

use std::path::Path;

use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};

use crate::constants::{DEFAULT_CUSTOM_FILTER_INCREMENT, SCHEMA_VERSION};
use crate::diff::apply_rcs_diff;
use crate::error::FlmError;
use crate::integrity::{
    blake3_hex, constant_time_eq, derive_integrity_key, sign_filter_count, sign_filter_metadata,
    sign_filter_text, FilterMetadataSignInput, IntegrityMismatch,
};
use crate::preprocessor::{count_rules, has_directives};

/// Verbatim 12-table SQLite DDL from specs/06 §2.2 (`schema_version = 7`).
pub const SCHEMA_V7_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS [metadata] (
    [rowid] INTEGER PRIMARY KEY,
    [schema_version] INTEGER NOT NULL,
    [custom_filter_increment] INTEGER NOT NULL,
    [filter_count_signature] TEXT
);

CREATE TABLE IF NOT EXISTS [filter_group] (
    [group_id] INTEGER NOT NULL PRIMARY KEY,
    [name] TEXT,
    [display_number] INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS [filter_tag] (
    tag_id INTEGER NOT NULL PRIMARY KEY,
    keyword TEXT
);

CREATE TABLE IF NOT EXISTS "filter" (
    [filter_id] INTEGER PRIMARY KEY,
    [group_id] INTEGER NOT NULL,
    [version] TEXT,
    [last_update_time] INTEGER NOT NULL,
    [last_download_time] INTEGER NOT NULL,
    [display_number] INTEGER NOT NULL DEFAULT 0,
    [title] TEXT,
    [description] TEXT,
    [homepage] TEXT,
    [license] TEXT,
    [checksum] TEXT,
    [expires] INTEGER,
    [download_url] TEXT,
    [subscription_url] TEXT,
    [is_enabled] BOOLEAN NOT NULL DEFAULT 0,
    [is_installed] BOOLEAN NOT NULL DEFAULT 0,
    [is_trusted] BOOLEAN NOT NULL DEFAULT 0,
    [is_user_title] BOOLEAN NOT NULL DEFAULT 0,
    [is_user_description] BOOLEAN NOT NULL DEFAULT 0,
    [integrity_signature] TEXT
);

CREATE TABLE IF NOT EXISTS [rules_list] (
    [filter_id] INTEGER NOT NULL,
    [rules_text] TEXT,
    [disabled_rules_text] TEXT,
    [rules_count] INTEGER NOT NULL DEFAULT 0,
    [has_directives] BOOLEAN NOT NULL DEFAULT 1,
    [text_hash] TEXT,
    [integrity_signature] TEXT,
    CONSTRAINT [filter_id] UNIQUE (filter_id)
);

CREATE TABLE IF NOT EXISTS [diff_updates] (
    [filter_id] INTEGER NOT NULL,
    [next_path] TEXT,
    [next_check_time] INTEGER NOT NULL,
    CONSTRAINT [filter_id] UNIQUE (filter_id)
);

CREATE TABLE IF NOT EXISTS [filter_includes] (
    [row_id] INTEGER PRIMARY KEY,
    [filter_id] INTEGER NOT NULL,
    [absolute_url] TEXT NOT NULL,
    [body] TEXT NOT NULL,
    [rules_count] INTEGER NOT NULL,
    [body_hash] TEXT,
    [integrity_signature] TEXT
);
CREATE INDEX IF NOT EXISTS [filter_includes_filter_id] ON [filter_includes] ([filter_id]);

CREATE TABLE IF NOT EXISTS [filter_filter_tag] (
    [tag_id] INTEGER NOT NULL,
    [filter_id] INTEGER NOT NULL,
    CONSTRAINT [filter_filter_tag_pkey] PRIMARY KEY ([tag_id], [filter_id])
);

CREATE TABLE IF NOT EXISTS [filter_locale] (
    [filter_id] INTEGER NOT NULL,
    [lang] TEXT,
    CONSTRAINT [filter_locale_pkey] PRIMARY KEY ([filter_id], [lang])
);

CREATE TABLE IF NOT EXISTS [filter_localisation] (
    [filter_id] INTEGER NOT NULL,
    [lang] TEXT,
    [name] TEXT,
    [description] TEXT,
    CONSTRAINT [filter_localisation_pkey] PRIMARY KEY ([filter_id], [lang])
);

CREATE TABLE IF NOT EXISTS [filter_group_localisation] (
    [group_id] INTEGER NOT NULL,
    [lang] TEXT NOT NULL,
    [name] TEXT,
    CONSTRAINT [pkey] PRIMARY KEY ([group_id], [lang])
);

CREATE TABLE IF NOT EXISTS [filter_tag_localisation] (
    [tag_id] INTEGER NOT NULL,
    [lang] TEXT NOT NULL,
    [name] TEXT,
    [description] TEXT,
    CONSTRAINT [pkey] PRIMARY KEY ([tag_id], [lang])
);
"#;

/// Row model for the `filter` table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterRecord {
    pub filter_id: i32,
    pub group_id: i32,
    pub version: Option<String>,
    pub last_update_time: i64,
    pub last_download_time: i64,
    pub display_number: i32,
    pub title: Option<String>,
    pub description: Option<String>,
    pub homepage: Option<String>,
    pub license: Option<String>,
    pub checksum: Option<String>,
    pub expires: Option<i64>,
    pub download_url: Option<String>,
    pub subscription_url: Option<String>,
    pub is_enabled: bool,
    pub is_installed: bool,
    pub is_trusted: bool,
    pub is_user_title: bool,
    pub is_user_description: bool,
}

/// Filter List Manager SQLite repository with optional BLAKE3 integrity key.
pub struct FlmStore {
    conn: Connection,
    derived_key: Option<[u8; 32]>,
}

impl FlmStore {
    /// Opens an on-disk FLM SQLite database, enables WAL mode, and runs migrations to v7.
    pub fn open(path: impl AsRef<Path>, integrity_key: Option<&str>) -> Result<Self, FlmError> {
        let conn = Connection::open(path)?;
        let _: String = conn.query_row("PRAGMA journal_mode = WAL;", [], |r| r.get(0))?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        Self::init(conn, integrity_key)
    }

    /// Opens an in-memory FLM SQLite database (useful for tests).
    pub fn open_in_memory(integrity_key: Option<&str>) -> Result<Self, FlmError> {
        let conn = Connection::open_in_memory()?;
        Self::init(conn, integrity_key)
    }

    /// Wraps an existing SQLite connection and runs idempotent migrations to v7.
    pub fn from_connection(conn: Connection, integrity_key: Option<&str>) -> Result<Self, FlmError> {
        Self::init(conn, integrity_key)
    }

    fn init(conn: Connection, integrity_key: Option<&str>) -> Result<Self, FlmError> {
        let derived_key = match integrity_key {
            Some(k) if !k.is_empty() => Some(derive_integrity_key(k)?),
            _ => None,
        };
        let mut store = Self { conn, derived_key };
        store.run_migrations()?;
        Ok(store)
    }

    /// Returns a reference to the underlying SQLite connection (for tests/diagnostics).
    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    /// Reads the current `metadata.schema_version` (`0` if uninitialized).
    pub fn schema_version(&self) -> Result<i64, FlmError> {
        let has_metadata: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='metadata')",
            [],
            |r| r.get(0),
        )?;
        if !has_metadata {
            return Ok(0);
        }
        let ver: Option<i64> = self
            .conn
            .query_row(
                "SELECT schema_version FROM metadata WHERE rowid = 1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        Ok(ver.unwrap_or(0))
    }

    /// Idempotent migration runner advancing `schema_version` from `0..=6` to `7`.
    pub fn run_migrations(&mut self) -> Result<(), FlmError> {
        let current = self.schema_version()?;
        if current == 0 {
            self.conn.execute_batch(SCHEMA_V7_DDL)?;
            self.conn.execute(
                "INSERT OR IGNORE INTO metadata (rowid, schema_version, custom_filter_increment, filter_count_signature)
                 VALUES (1, ?1, ?2, NULL)",
                params![SCHEMA_VERSION, DEFAULT_CUSTOM_FILTER_INCREMENT],
            )?;
            return Ok(());
        }

        // Incremental column migrations for legacy databases (001..007)
        for next_ver in (current + 1)..=SCHEMA_VERSION {
            match next_ver {
                1 => {
                    // 001: Ensure base tables exist without restrictive download_url constraint.
                    self.conn.execute_batch(SCHEMA_V7_DDL)?;
                }
                2 => {
                    ensure_column(&self.conn, "rules_list", "rules_count", "INTEGER NOT NULL DEFAULT 0")?;
                    let rows: Vec<(i32, String)> = {
                        let mut stmt = self
                            .conn
                            .prepare("SELECT filter_id, COALESCE(rules_text, '') FROM rules_list")?;
                        let iter = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
                        iter.collect::<Result<Vec<_>, _>>()?
                    };
                    for (fid, text) in rows {
                        self.conn.execute(
                            "UPDATE rules_list SET rules_count = ?1 WHERE filter_id = ?2",
                            params![count_rules(&text), fid],
                        )?;
                    }
                }
                3 => {
                    ensure_column(&self.conn, "filter", "is_user_title", "BOOLEAN NOT NULL DEFAULT 0")?;
                    ensure_column(&self.conn, "filter", "is_user_description", "BOOLEAN NOT NULL DEFAULT 0")?;
                }
                4 => {
                    ensure_column(&self.conn, "rules_list", "has_directives", "BOOLEAN NOT NULL DEFAULT 1")?;
                    self.conn.execute_batch(
                        "CREATE TABLE IF NOT EXISTS [filter_includes] (
                            [row_id] INTEGER PRIMARY KEY,
                            [filter_id] INTEGER NOT NULL,
                            [absolute_url] TEXT NOT NULL,
                            [body] TEXT NOT NULL,
                            [rules_count] INTEGER NOT NULL,
                            [body_hash] TEXT,
                            [integrity_signature] TEXT
                        );
                        CREATE INDEX IF NOT EXISTS [filter_includes_filter_id] ON [filter_includes] ([filter_id]);",
                    )?;
                }
                5 => {
                    ensure_column(&self.conn, "rules_list", "text_hash", "TEXT")?;
                    ensure_column(&self.conn, "filter_includes", "body_hash", "TEXT")?;
                }
                6 => {
                    ensure_column(&self.conn, "rules_list", "integrity_signature", "TEXT")?;
                    ensure_column(&self.conn, "filter_includes", "integrity_signature", "TEXT")?;
                }
                7 => {
                    ensure_column(&self.conn, "filter", "integrity_signature", "TEXT")?;
                    ensure_column(&self.conn, "metadata", "filter_count_signature", "TEXT")?;
                }
                _ => {}
            }
            self.conn.execute(
                "UPDATE metadata SET schema_version = ?1 WHERE rowid = 1",
                params![next_ver],
            )?;
        }

        Ok(())
    }

    /// Inserts or updates a `filter` row and updates its integrity signature & filter count signature
    /// when an integrity key is configured.
    pub fn upsert_filter(&mut self, record: &FilterRecord) -> Result<(), FlmError> {
        let sig = self.derived_key.as_ref().map(|dk| {
            sign_filter_metadata(
                dk,
                &FilterMetadataSignInput {
                    filter_id: record.filter_id,
                    group_id: record.group_id,
                    title: record.title.as_deref().unwrap_or(""),
                    download_url: record.download_url.as_deref().unwrap_or(""),
                    version: record.version.as_deref().unwrap_or(""),
                    is_enabled: record.is_enabled,
                    is_installed: record.is_installed,
                    is_trusted: record.is_trusted,
                    last_update_time: record.last_update_time.max(0) as u64,
                    last_download_time: record.last_download_time.max(0) as u64,
                },
            )
        });

        self.conn.execute(
            "INSERT INTO \"filter\" (
                filter_id, group_id, version, last_update_time, last_download_time,
                display_number, title, description, homepage, license, checksum, expires,
                download_url, subscription_url, is_enabled, is_installed, is_trusted,
                is_user_title, is_user_description, integrity_signature
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)
            ON CONFLICT(filter_id) DO UPDATE SET
                group_id = excluded.group_id,
                version = excluded.version,
                last_update_time = excluded.last_update_time,
                last_download_time = excluded.last_download_time,
                display_number = excluded.display_number,
                title = excluded.title,
                description = excluded.description,
                homepage = excluded.homepage,
                license = excluded.license,
                checksum = excluded.checksum,
                expires = excluded.expires,
                download_url = excluded.download_url,
                subscription_url = excluded.subscription_url,
                is_enabled = excluded.is_enabled,
                is_installed = excluded.is_installed,
                is_trusted = excluded.is_trusted,
                is_user_title = excluded.is_user_title,
                is_user_description = excluded.is_user_description,
                integrity_signature = excluded.integrity_signature",
            params![
                record.filter_id,
                record.group_id,
                record.version,
                record.last_update_time,
                record.last_download_time,
                record.display_number,
                record.title,
                record.description,
                record.homepage,
                record.license,
                record.checksum,
                record.expires,
                record.download_url,
                record.subscription_url,
                record.is_enabled,
                record.is_installed,
                record.is_trusted,
                record.is_user_title,
                record.is_user_description,
                sig,
            ],
        )?;

        self.refresh_filter_count_signature()?;
        Ok(())
    }

    /// Saves rule text for `filter_id`, preserving any existing `disabled_rules_text`.
    pub fn save_rules_list(&mut self, filter_id: i32, rules_text: &str) -> Result<(), FlmError> {
        let count = count_rules(rules_text);
        let directives = has_directives(rules_text);
        let hash = blake3_hex(rules_text);
        let sig = self
            .derived_key
            .as_ref()
            .map(|dk| sign_filter_text(dk, filter_id, rules_text));

        self.conn.execute(
            "INSERT INTO rules_list (filter_id, rules_text, disabled_rules_text, rules_count, has_directives, text_hash, integrity_signature)
             VALUES (?1, ?2, '', ?3, ?4, ?5, ?6)
             ON CONFLICT(filter_id) DO UPDATE SET
                rules_text = excluded.rules_text,
                rules_count = excluded.rules_count,
                has_directives = excluded.has_directives,
                text_hash = excluded.text_hash,
                integrity_signature = excluded.integrity_signature",
            params![filter_id, rules_text, count, directives, hash, sig],
        )?;
        Ok(())
    }

    /// Persists user-disabled rules separately so filter updates never overwrite user toggles.
    pub fn save_disabled_rules(
        &mut self,
        filter_id: i32,
        disabled_rules: &[String],
    ) -> Result<(), FlmError> {
        let joined = disabled_rules.join("\n");
        let updated = self.conn.execute(
            "UPDATE rules_list SET disabled_rules_text = ?1 WHERE filter_id = ?2",
            params![joined, filter_id],
        )?;
        if updated == 0 {
            return Err(FlmError::EntityNotFound(format!("rules_list[{filter_id}]")));
        }
        Ok(())
    }

    /// Reads user-disabled rules stored for `filter_id`.
    pub fn get_disabled_rules(&self, filter_id: i32) -> Result<Vec<String>, FlmError> {
        let text: Option<String> = self
            .conn
            .query_row(
                "SELECT disabled_rules_text FROM rules_list WHERE filter_id = ?1",
                params![filter_id],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        Ok(text
            .unwrap_or_default()
            .lines()
            .filter(|l| !l.is_empty())
            .map(ToOwned::to_owned)
            .collect())
    }

    /// Stores a preprocessed `!#include` body with its BLAKE3 hash & optional signature.
    pub fn add_filter_include(
        &mut self,
        filter_id: i32,
        absolute_url: &str,
        body: &str,
    ) -> Result<(), FlmError> {
        let count = count_rules(body);
        let hash = blake3_hex(body);
        let sig = self
            .derived_key
            .as_ref()
            .map(|dk| sign_filter_text(dk, filter_id, body));
        self.conn.execute(
            "INSERT INTO filter_includes (filter_id, absolute_url, body, rules_count, body_hash, integrity_signature)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![filter_id, absolute_url, body, count, hash, sig],
        )?;
        Ok(())
    }

    /// Records the next incremental patch URL and timestamp in `diff_updates`.
    pub fn upsert_diff_update(
        &mut self,
        filter_id: i32,
        next_path: Option<&str>,
        next_check_time: i64,
    ) -> Result<(), FlmError> {
        self.conn.execute(
            "INSERT INTO diff_updates (filter_id, next_path, next_check_time)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(filter_id) DO UPDATE SET
                next_path = excluded.next_path,
                next_check_time = excluded.next_check_time",
            params![filter_id, next_path, next_check_time],
        )?;
        Ok(())
    }

    /// Applies an RCS patch atomically in a SQLite transaction, validating checksum before swap.
    pub fn apply_patch_atomically(
        &mut self,
        filter_id: i32,
        patch_text: &str,
        next_path: Option<&str>,
        next_check_time: i64,
    ) -> Result<String, FlmError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let base_text: String = tx
            .query_row(
                "SELECT COALESCE(rules_text, '') FROM rules_list WHERE filter_id = ?1",
                params![filter_id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| FlmError::EntityNotFound(format!("rules_list[{filter_id}]")))?;

        let patched = apply_rcs_diff(&base_text, patch_text)?;
        let count = count_rules(&patched);
        let directives = has_directives(&patched);
        let hash = blake3_hex(&patched);
        let sig = self
            .derived_key
            .as_ref()
            .map(|dk| sign_filter_text(dk, filter_id, &patched));

        tx.execute(
            "UPDATE rules_list
             SET rules_text = ?1, rules_count = ?2, has_directives = ?3, text_hash = ?4, integrity_signature = ?5
             WHERE filter_id = ?6",
            params![patched, count, directives, hash, sig, filter_id],
        )?;
        tx.execute(
            "INSERT INTO diff_updates (filter_id, next_path, next_check_time)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(filter_id) DO UPDATE SET
                next_path = excluded.next_path,
                next_check_time = excluded.next_check_time",
            params![filter_id, next_path, next_check_time],
        )?;
        tx.commit()?;
        Ok(patched)
    }

    /// Re-signs `metadata.filter_count_signature`, every `filter`, `rules_list`, and `filter_includes` row.
    pub fn sign_all_data(&mut self) -> Result<(), FlmError> {
        let dk = self.derived_key.ok_or(FlmError::FieldIsEmpty {
            field: "integrity_key",
        })?;

        let filters = self.load_filter_sign_rows()?;
        for (fid, group_id, title, dl_url, version, en, inst, trust, lut, ldt) in &filters {
            let sig = sign_filter_metadata(
                &dk,
                &FilterMetadataSignInput {
                    filter_id: *fid,
                    group_id: *group_id,
                    title,
                    download_url: dl_url,
                    version,
                    is_enabled: *en,
                    is_installed: *inst,
                    is_trusted: *trust,
                    last_update_time: *lut,
                    last_download_time: *ldt,
                },
            );
            self.conn.execute(
                "UPDATE \"filter\" SET integrity_signature = ?1 WHERE filter_id = ?2",
                params![sig, fid],
            )?;
        }

        let rules_rows: Vec<(i32, String)> = {
            let mut stmt = self
                .conn
                .prepare("SELECT filter_id, COALESCE(rules_text, '') FROM rules_list")?;
            let iter = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
            iter.collect::<Result<Vec<_>, _>>()?
        };
        for (fid, text) in rules_rows {
            let hash = blake3_hex(&text);
            let sig = sign_filter_text(&dk, fid, &text);
            self.conn.execute(
                "UPDATE rules_list SET text_hash = ?1, integrity_signature = ?2 WHERE filter_id = ?3",
                params![hash, sig, fid],
            )?;
        }

        let inc_rows: Vec<(i64, i32, String)> = {
            let mut stmt = self
                .conn
                .prepare("SELECT row_id, filter_id, body FROM filter_includes")?;
            let iter = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            iter.collect::<Result<Vec<_>, _>>()?
        };
        for (rid, fid, body) in inc_rows {
            let hash = blake3_hex(&body);
            let sig = sign_filter_text(&dk, fid, &body);
            self.conn.execute(
                "UPDATE filter_includes SET body_hash = ?1, integrity_signature = ?2 WHERE row_id = ?3",
                params![hash, sig, rid],
            )?;
        }

        self.refresh_filter_count_signature()?;
        Ok(())
    }

    /// Verifies `filter_count_signature`, `filter` metadata signatures, `rules_list` hashes/signatures,
    /// and `filter_includes` hashes/signatures. Fails closed with `FieldIsEmpty` when no key is set.
    pub fn verify_integrity(&self) -> Result<Vec<IntegrityMismatch>, FlmError> {
        let dk = self.derived_key.ok_or(FlmError::FieldIsEmpty {
            field: "integrity_key",
        })?;
        let mut mismatches = Vec::new();

        // 1. filter_count_signature
        let count: u64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM \"filter\"", [], |r| r.get::<_, i64>(0))?
            .max(0) as u64;
        let expected_count_sig = sign_filter_count(&dk, count);
        let stored_count_sig: Option<String> = self
            .conn
            .query_row(
                "SELECT filter_count_signature FROM metadata WHERE rowid = 1",
                [],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        if !matches!(stored_count_sig.as_deref(), Some(s) if constant_time_eq(s, &expected_count_sig)) {
            mismatches.push(IntegrityMismatch {
                table: "metadata".to_string(),
                filter_id: 0,
                field: "filter_count_signature".to_string(),
                expected: expected_count_sig,
                actual: stored_count_sig,
            });
        }

        // 2. filter table metadata signatures
        let mut stmt = self.conn.prepare(
            "SELECT filter_id, group_id, COALESCE(title,''), COALESCE(download_url,''), COALESCE(version,''),
                    is_enabled, is_installed, is_trusted, last_update_time, last_download_time, integrity_signature
             FROM \"filter\"",
        )?;
        let filter_rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i32>(0)?,
                r.get::<_, i32>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, bool>(5)?,
                r.get::<_, bool>(6)?,
                r.get::<_, bool>(7)?,
                r.get::<_, i64>(8)?.max(0) as u64,
                r.get::<_, i64>(9)?.max(0) as u64,
                r.get::<_, Option<String>>(10)?,
            ))
        })?;
        for row in filter_rows {
            let (fid, gid, title, dl_url, ver, en, inst, trust, lut, ldt, stored_sig) = row?;
            let expected = sign_filter_metadata(
                &dk,
                &FilterMetadataSignInput {
                    filter_id: fid,
                    group_id: gid,
                    title: &title,
                    download_url: &dl_url,
                    version: &ver,
                    is_enabled: en,
                    is_installed: inst,
                    is_trusted: trust,
                    last_update_time: lut,
                    last_download_time: ldt,
                },
            );
            if !matches!(stored_sig.as_deref(), Some(s) if constant_time_eq(s, &expected)) {
                mismatches.push(IntegrityMismatch {
                    table: "filter".to_string(),
                    filter_id: fid,
                    field: "integrity_signature".to_string(),
                    expected,
                    actual: stored_sig,
                });
            }
        }

        // 3. rules_list text_hash & integrity_signature
        let mut rstmt = self.conn.prepare(
            "SELECT filter_id, COALESCE(rules_text,''), text_hash, integrity_signature FROM rules_list",
        )?;
        let r_rows = rstmt.query_map([], |r| {
            Ok((
                r.get::<_, i32>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, Option<String>>(3)?,
            ))
        })?;
        for row in r_rows {
            let (fid, text, stored_hash, stored_sig) = row?;
            let expected_hash = blake3_hex(&text);
            if !matches!(stored_hash.as_deref(), Some(h) if constant_time_eq(h, &expected_hash)) {
                mismatches.push(IntegrityMismatch {
                    table: "rules_list".to_string(),
                    filter_id: fid,
                    field: "text_hash".to_string(),
                    expected: expected_hash,
                    actual: stored_hash,
                });
            }
            let expected_sig = sign_filter_text(&dk, fid, &text);
            if !matches!(stored_sig.as_deref(), Some(s) if constant_time_eq(s, &expected_sig)) {
                mismatches.push(IntegrityMismatch {
                    table: "rules_list".to_string(),
                    filter_id: fid,
                    field: "integrity_signature".to_string(),
                    expected: expected_sig,
                    actual: stored_sig,
                });
            }
        }

        // 4. filter_includes body_hash & integrity_signature
        let mut istmt = self.conn.prepare(
            "SELECT filter_id, body, body_hash, integrity_signature FROM filter_includes",
        )?;
        let i_rows = istmt.query_map([], |r| {
            Ok((
                r.get::<_, i32>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, Option<String>>(3)?,
            ))
        })?;
        for row in i_rows {
            let (fid, body, stored_hash, stored_sig) = row?;
            let expected_hash = blake3_hex(&body);
            if !matches!(stored_hash.as_deref(), Some(h) if constant_time_eq(h, &expected_hash)) {
                mismatches.push(IntegrityMismatch {
                    table: "filter_includes".to_string(),
                    filter_id: fid,
                    field: "body_hash".to_string(),
                    expected: expected_hash,
                    actual: stored_hash,
                });
            }
            let expected_sig = sign_filter_text(&dk, fid, &body);
            if !matches!(stored_sig.as_deref(), Some(s) if constant_time_eq(s, &expected_sig)) {
                mismatches.push(IntegrityMismatch {
                    table: "filter_includes".to_string(),
                    filter_id: fid,
                    field: "integrity_signature".to_string(),
                    expected: expected_sig,
                    actual: stored_sig,
                });
            }
        }

        Ok(mismatches)
    }

    fn refresh_filter_count_signature(&self) -> Result<(), FlmError> {
        if let Some(dk) = self.derived_key.as_ref() {
            let count: u64 = self
                .conn
                .query_row("SELECT COUNT(*) FROM \"filter\"", [], |r| r.get::<_, i64>(0))?
                .max(0) as u64;
            let sig = sign_filter_count(dk, count);
            self.conn.execute(
                "UPDATE metadata SET filter_count_signature = ?1 WHERE rowid = 1",
                params![sig],
            )?;
        }
        Ok(())
    }

    #[allow(clippy::type_complexity)]
    fn load_filter_sign_rows(
        &self,
    ) -> Result<Vec<(i32, i32, String, String, String, bool, bool, bool, u64, u64)>, FlmError> {
        let mut stmt = self.conn.prepare(
            "SELECT filter_id, group_id, COALESCE(title,''), COALESCE(download_url,''), COALESCE(version,''),
                    is_enabled, is_installed, is_trusted, last_update_time, last_download_time
             FROM \"filter\"",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
                r.get::<_, i64>(8)?.max(0) as u64,
                r.get::<_, i64>(9)?.max(0) as u64,
            ))
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }
}

fn ensure_column(conn: &Connection, table: &str, col: &str, decl: &str) -> Result<(), FlmError> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info(\"{table}\")"))?;
    let existing: Vec<String> = stmt
        .query_map([], |r| r.get(1))?
        .collect::<Result<Vec<_>, _>>()?;
    if !existing.iter().any(|c| c == col) {
        conn.execute(&format!("ALTER TABLE \"{table}\" ADD COLUMN [{col}] {decl}"), [])?;
    }
    Ok(())
}

//! SieveWire Filter List Manager (`sievewire-flm`).
//! Implements the 12-table SQLite schema (v7), BLAKE3 integrity signing/verification,
//! `!#if`/`!#include` preprocessor with origin & scheme guards, non-filter body sniffing,
//! and atomic RCS differential updates (specs/06 §6.1–6.2).

pub mod constants;
pub mod diff;
pub mod error;
pub mod integrity;
pub mod preprocessor;
pub mod store;

pub use constants::*;
pub use diff::{apply_rcs_diff, parse_diff_patch, resolve_diff_url, DiffDirective};
pub use error::{FlmError, ParserError};
pub use integrity::{
    blake3_hex, derive_integrity_key, generate_random_key, sign_filter_count,
    sign_filter_metadata, sign_filter_text, FilterMetadataSignInput, IntegrityMismatch,
};
pub use preprocessor::{
    count_rules, eval_if_expression, has_directives, parse_expires_seconds, parse_header_metadata,
    preprocess_filter, sniff_is_likely_filter, validate_include_url, FilterHeaderMetadata,
    PreprocessedFilter,
};
pub use store::{FilterRecord, FlmStore, SCHEMA_V7_DDL};

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn sample_filter(id: i32) -> FilterRecord {
        FilterRecord {
            filter_id: id,
            group_id: SPECIAL_GROUP_ID,
            version: Some("1.0.0".to_string()),
            last_update_time: 1_792_059_013,
            last_download_time: 1_792_059_013,
            display_number: 1,
            title: Some("SieveWire Base".to_string()),
            description: Some("Core adblocking list".to_string()),
            homepage: Some("https://filters.sievewire.org".to_string()),
            license: Some("GPL-3.0".to_string()),
            checksum: None,
            expires: Some(DEFAULT_EXPIRES_SEC),
            download_url: Some("https://filters.sievewire.org/base.txt".to_string()),
            subscription_url: Some("https://filters.sievewire.org/base.txt".to_string()),
            is_enabled: true,
            is_installed: true,
            is_trusted: true,
            is_user_title: false,
            is_user_description: false,
        }
    }

    #[test]
    fn schema_has_all_12_tables_at_version_7() {
        let store = FlmStore::open_in_memory(None).unwrap();
        assert_eq!(store.schema_version().unwrap(), 7);

        let mut stmt = store
            .connection()
            .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
            .unwrap();
        let tables: Vec<String> = stmt
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();

        for expected in [
            "diff_updates",
            "filter",
            "filter_filter_tag",
            "filter_group",
            "filter_group_localisation",
            "filter_includes",
            "filter_locale",
            "filter_localisation",
            "filter_tag",
            "filter_tag_localisation",
            "metadata",
            "rules_list",
        ] {
            assert!(
                tables.contains(&expected.to_string()),
                "missing table {expected}"
            );
        }
    }

    #[test]
    fn legacy_schema_migration_upgrades_to_v7() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE metadata (rowid INTEGER PRIMARY KEY, schema_version INTEGER NOT NULL, custom_filter_increment INTEGER NOT NULL);
             INSERT INTO metadata VALUES (1, 1, -10000);
             CREATE TABLE \"filter\" (filter_id INTEGER PRIMARY KEY, group_id INTEGER NOT NULL, version TEXT, last_update_time INTEGER NOT NULL, last_download_time INTEGER NOT NULL, display_number INTEGER NOT NULL DEFAULT 0, title TEXT, description TEXT, homepage TEXT, license TEXT, checksum TEXT, expires INTEGER, download_url TEXT, subscription_url TEXT, is_enabled BOOLEAN NOT NULL DEFAULT 0, is_installed BOOLEAN NOT NULL DEFAULT 0, is_trusted BOOLEAN NOT NULL DEFAULT 0);
             CREATE TABLE rules_list (filter_id INTEGER NOT NULL UNIQUE, rules_text TEXT, disabled_rules_text TEXT);
             INSERT INTO rules_list VALUES (2, '! comment\n||ads.example^\n\n||trk.example^', '');",
        )
        .unwrap();
        let mut store = FlmStore::from_connection(conn, None).unwrap();
        assert_eq!(store.schema_version().unwrap(), 7);
        let count: i64 = store
            .connection()
            .query_row("SELECT rules_count FROM rules_list WHERE filter_id = 2", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 2);
        // Running migrations again is strictly idempotent
        store.run_migrations().unwrap();
        assert_eq!(store.schema_version().unwrap(), 7);
    }

    #[test]
    fn blake3_sign_and_tamper_detection() {
        let key = generate_random_key();
        assert_eq!(key.len(), 64);

        let mut store = FlmStore::open_in_memory(Some(&key)).unwrap();
        store.upsert_filter(&sample_filter(1)).unwrap();
        store
            .save_rules_list(1, "! Title: Test\n||ads.example^\n")
            .unwrap();
        store
            .add_filter_include(1, "https://filters.sievewire.org/inc.txt", "||inc.example^")
            .unwrap();

        assert!(store.verify_integrity().unwrap().is_empty());

        // Tamper with rules_text directly in SQLite
        store
            .connection()
            .execute(
                "UPDATE rules_list SET rules_text = '||tampered.example^' WHERE filter_id = 1",
                [],
            )
            .unwrap();

        let mismatches = store.verify_integrity().unwrap();
        assert!(
            mismatches
                .iter()
                .any(|m| m.table == "rules_list" && m.field == "integrity_signature"),
            "expected signature mismatch on tampered rules_list"
        );
        assert!(
            mismatches
                .iter()
                .any(|m| m.table == "rules_list" && m.field == "text_hash"),
            "expected text_hash mismatch on tampered rules_list"
        );
    }

    #[test]
    fn verify_integrity_requires_non_empty_key() {
        let store = FlmStore::open_in_memory(None).unwrap();
        let err = store.verify_integrity().unwrap_err();
        assert!(matches!(
            err,
            FlmError::FieldIsEmpty {
                field: "integrity_key"
            }
        ));
    }

    #[test]
    fn if_expression_nesting_and_precedence() {
        let mut consts = HashSet::new();
        consts.insert("windows".to_string());
        consts.insert("sievewire".to_string());

        assert!(eval_if_expression("(sievewire_app_windows || windows) && !mac", &consts, 1).unwrap());
        assert!(eval_if_expression("!(true && false)", &consts, 2).unwrap());
        assert!(!eval_if_expression("true || false && false ? bad", &consts, 3).is_ok());
        assert!(eval_if_expression("true || false && false", &consts, 4).unwrap());
        assert!(matches!(
            eval_if_expression("   ", &consts, 5),
            Err(ParserError::EmptyIf { line: 5 })
        ));
    }

    #[test]
    fn include_guards_reject_file_remote_cross_origin_and_cycles() {
        let root = "https://example.com/list.txt";
        assert!(matches!(
            validate_include_url(root, "file:///etc/passwd"),
            Err(ParserError::SchemeIsIncorrect { .. })
        ));
        assert!(matches!(
            validate_include_url(root, "https://evil.com/x.txt"),
            Err(ParserError::CrossOriginInclude { .. })
        ));
        assert!(matches!(
            validate_include_url(root, "https://example.com/list.txt"),
            Err(ParserError::RecursiveInclusion { .. })
        ));
        assert_eq!(
            validate_include_url(root, "sub/part.txt").unwrap().as_str(),
            "https://example.com/sub/part.txt"
        );

        let consts = HashSet::from(["windows".to_string()]);
        let body = "!#if windows\n||win.example^\n!#include part.txt\n!#else\n||other.example^\n!#endif";
        let out = preprocess_filter(root, body, &consts, &mut |url| {
            assert_eq!(url.as_str(), "https://example.com/part.txt");
            Ok("||from-inc.example^".to_string())
        })
        .unwrap();
        assert_eq!(out.rules_text, "||win.example^\n||from-inc.example^");
        assert_eq!(out.includes.len(), 1);
    }

    #[test]
    fn magic_sniffer_rejects_html_json_pdf() {
        assert!(sniff_is_likely_filter(b"<!DOCTYPE html><html></html>").is_err());
        assert!(sniff_is_likely_filter(b"%PDF-1.7\n...").is_err());
        assert!(sniff_is_likely_filter(br#"{"error":"not found"}"#).is_err());
        assert!(sniff_is_likely_filter(b"! Title: Good\n||ads.example^\n").is_ok());
    }

    #[test]
    fn rcs_diff_patch_and_atomic_swap() {
        let base = "line1\nline2\nline3";
        let expected = "line1\nline2-new\nline3\nline4";
        let sum = blake3_hex(expected);
        let patch = format!(
            "diff name:1-s-100-60.patch checksum:{sum} lines:5\nd2 1\na2 1\nline2-new\na3 1\nline4"
        );
        let patched = apply_rcs_diff(base, &patch).unwrap();
        assert_eq!(patched, expected);

        let bad_lines = "diff name:1.patch lines:10\nd1 1";
        assert!(apply_rcs_diff(base, bad_lines).is_err());

        let oob = "diff name:1.patch lines:1\nd50 1";
        assert!(matches!(
            apply_rcs_diff(base, oob),
            Err(ParserError::DiffLineOutOfBounds { .. })
        ));

        let mut store = FlmStore::open_in_memory(Some(&generate_random_key())).unwrap();
        store.upsert_filter(&sample_filter(10)).unwrap();
        store.save_rules_list(10, base).unwrap();
        let saved = store
            .apply_patch_atomically(10, &patch, Some("../patches/10/next.patch"), 1_792_062_613)
            .unwrap();
        assert_eq!(saved, expected);
        assert!(store.verify_integrity().unwrap().is_empty());
    }

    #[test]
    fn reserved_filter_ids_match_spec() {
        assert_eq!(USER_FILTER_ID, -2_147_483_648);
        assert_eq!(CUSTOM_GROUP_ID, -2_147_483_648);
        assert_eq!(SPECIAL_GROUP_ID, 0);
        assert_eq!(CUSTOM_FILTERS_START_ID, -2_000_000_000);
    }

    #[test]
    fn disabled_rules_persist_independently_across_rule_updates() {
        let mut store = FlmStore::open_in_memory(None).unwrap();
        store.save_rules_list(2, "||a.example^\n||b.example^").unwrap();
        store
            .save_disabled_rules(2, &["||a.example^".to_string()])
            .unwrap();
        store
            .save_rules_list(2, "||a.example^\n||b.example^\n||c.example^")
            .unwrap();
        assert_eq!(store.get_disabled_rules(2).unwrap(), vec!["||a.example^"]);
    }

    #[test]
    fn rcs_diff_preserves_crlf_and_rejects_unordered_or_overflowing_ops() {
        let base_crlf = "line1\r\nline2\r\n";
        let expected_crlf = "line1\r\nline2-new\r\n";
        let sum = blake3_hex(expected_crlf);
        let patch = format!(
            "diff name:crlf.patch checksum:{sum} lines:3\nd2 1\na2 1\nline2-new"
        );
        assert_eq!(apply_rcs_diff(base_crlf, &patch).unwrap(), expected_crlf);

        let base_lf_nl = "a\nb\n";
        let expected_lf_nl = "a\nc\n";
        let sum_nl = blake3_hex(expected_lf_nl);
        let patch_nl = format!(
            "diff name:nl.patch checksum:{sum_nl} lines:3\nd2 1\na2 1\nc"
        );
        assert_eq!(apply_rcs_diff(base_lf_nl, &patch_nl).unwrap(), expected_lf_nl);

        let unordered = "diff name:bad.patch lines:2\nd2 1\nd1 1";
        assert!(apply_rcs_diff("l1\nl2\nl3", unordered).is_err());

        let overflow = format!("diff name:ovf.patch lines:1\nd1 {}", usize::MAX);
        assert!(apply_rcs_diff("l1\nl2", &overflow).is_err());
    }
}

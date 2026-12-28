# Track 6 — FilterListManager, Databases & App State (`AdGuardFLM.dll` + `default.adg`)

> **Binaries:** `x64\AdGuardFLM.dll` (`filter_list_manager_ffi.dll`), `AdGuard.FilterListManager.dll`, `Adguard.Service.dll`, `Adguard.Service.Models.dll`, `default.adg`

---

## Micro-Phase `6.1` — FLM SQLite Schema, Diff Updates (`rcs_diff`) & Filter Integrity Signatures
- **Status:** `[x] Verified` | **Depth:** `Spec Ready`
- **Targets:**
  - `x64\AdGuardFLM.dll` — SHA-256: `62EA163AEBF5237D8CCBFC125961BFFF81261BE4137FB96BF18E4E3D0336688D` (`4,639,880` B; Rust cdylib)
  - `Arm64\AdGuardFLM.dll` — SHA-256: `C9159B2D79A21AD31032FB25B04EFAE1B05E5C3DBDCA65397DCE6C60AD6C42D0`
  - `x86\AdGuardFLM.dll` — SHA-256: `E22F67930EE2FD9A01C932B1C7DD4CE637BDB45D89DA7B33AD14B33F08F3EBD3`
  - `C:\ProgramData\Adguard\FLM\agflm_standard.db` (`37,986,304` B, `schema_version = 7`) & `agflm_dns.db` (`5,038,080` B, `schema_version = 7`) *(live DBs — hashes change on filter updates)*
  - `AdGuard.FilterListManager.dll` — *(managed wrapper: `FfiMethod`, `Configuration`, `AGOuterError`, `FilterIntegrityCheckFailed`)*

### 1. Observed Anchors & Symbol Map

Every native address/symbol referenced by this micro-phase is mapped below. All remaining sections use semantic names (with raw VAs only once where helpful).

| Address / Module | Suggested Semantic Name | Binary | Signature / Purpose | Verification Source |
|---|---|---|---|---|
| `0x180048900..0x1800489df` | `flm_init_integrity_key` | `AdGuardFLM.dll` | Derives 32-byte key via `blake3::derive_key("adguard-flm integrity signature v1", integrity_key)` and stores `Option<[u8; 32]>` at `manager + 0xe8..0x108` | Disasm |
| `0x18007fdb0..0x18007fe13` | `flm_derive_key_and_sign` | `AdGuardFLM.dll` | Re-derives 32-byte BLAKE3 key from `config.integrity_key` (`+0xb0/+0xb8`) and forwards to signer (`0x18007fc3c`) | Disasm |
| `0x180080231..0x1800802a9` | `flm_sign_filter_text` | `AdGuardFLM.dll` | Computes `blake3::keyed_hash(dk, filter_id.to_le_bytes() \|\| utf8_bytes)` for both `rules_list` and `filter_includes` (`0x78`-byte stride loop at `0x18007f960`) | Disasm |
| `0x18007fa66..0x18007fc3b` | `flm_sign_filter_metadata` | `AdGuardFLM.dll` | Computes canonical length-prefixed `BLAKE3::keyed_hash` over `filter` row fields (`4B + (8+s1) + (8+s2) + 3×1B + (8+s3) + 2×8B + 4B`) | Disasm |
| `0x18007fc3c..0x18007fd82` | `flm_maybe_resign_filter` | `AdGuardFLM.dll` | Re-signs `filter` row only when `integrity_signature` discriminant (`+0xd8`) `== 1` | Disasm |
| `0x18007ff65..0x18008004a` | `flm_sign_filter_count` | `AdGuardFLM.dll` | Computes `blake3::keyed_hash(derived_key, b"filter_count:" \|\| count.to_le_bytes())` and hex-encodes to `64` lowercase chars | Disasm |
| `0x180083cfc` | `blake3_derive_key` | `AdGuardFLM.dll` | `blake3-1.8.2` `derive_key(context, len, key_material, len) -> [u8; 32]` | Disasm |
| `0x180083d8d` | `blake3_hasher_new_keyed` | `AdGuardFLM.dll` | `blake3-1.8.2` `Hasher::new_keyed(&[u8; 32])` | Disasm |
| `0x180084022` | `blake3_hasher_update` | `AdGuardFLM.dll` | `blake3-1.8.2` `Hasher::update(&[u8])` | Disasm |
| `0x1800847eb` | `blake3_hasher_finalize` | `AdGuardFLM.dll` | `blake3-1.8.2` `Hasher::finalize() -> Hash` | Disasm |
| `0x18008316c` | `blake3_hash_to_hex` | `AdGuardFLM.dll` | Lowercase hex encoder producing 64-byte string | Disasm + live DB check |
| `crates\filter-list-manager\src\storage\migrations.rs` | `flm_migrations` | `AdGuardFLM.dll` | Runs embedded `001-migration.sql` .. `007-migration.sql` matching `(\d+)-migration.sql` | `.rdata` |
| `crates\filter-list-manager\src\filters\parser\diff_updates\diff_directives.rs` | `diff_directives_parser` | `AdGuardFLM.dll` | Parses `diff` directive (`name:`, `checksum:`, `lines:`, `h`/`m`/`s`, `.patch`) & validates line count | `.rdata` |
| `crates\filter-list-manager\src\filters\parser\rcs_diff\mod.rs` | `rcs_diff_apply` | `AdGuardFLM.dll` | Applies line-based RCS diff patch; reports line-bounds errors with first lines of base & diff | `.rdata` |
| `crates\filter-list-manager\src\filters\parser\filter_contents_provider\diff_path_provider.rs` | `diff_path_provider` | `AdGuardFLM.dll` | Resolves relative `Diff-Path` URLs, parses expiration units (`days`/`hours`/`minutes`/`seconds`), enforces `!#include` scheme/origin rules | `.rdata` |
| `crates\filter-list-manager\src\manager\managers\rules_list_manager.rs` | `rules_list_manager` | `AdGuardFLM.dll` | Manages `rules_list` CRUD, `sign_all_data`, and `verify_integrity` (requires `integrity_key`) | `.rdata` |
| `crates\filter-list-manager\src\storage\repositories\*` | `flm_repositories` | `AdGuardFLM.dll` | `filter`, `filter_group`, `filter_tag`, `filter_locale`, `filter_localisations`, `filter_includes`, `rules_list` repositories | `.rdata` |

> **Embedded Rust Dependencies Verified (`.rdata`):** `rusqlite-0.30.0`, `blake3-1.8.2`, `prost-0.13.5`, `reqwest-0.12.15`, `tokio-1.45.0`, `sha1-0.10.6`, `aho-corasick-1.1.3`, `async-compression-0.4.23` (gzip), `base64-0.22.1`, `chrono-0.4.41`, `crc32fast-1.4.2`, `faster-hex-0.10.0`.

---

### 2. Byte-Level Data Structures, Enums & Wire/IPC Contracts

#### 2.1 SQLite Database PRAGMAs & Live Row Counts (`agflm_standard.db` & `agflm_dns.db`)

| PRAGMA / Metric | `agflm_standard.db` | `agflm_dns.db` | Notes |
|---|---|---|---|
| `PRAGMA user_version` | `0` | `0` | Schema version tracked in `metadata.schema_version` (`7`) |
| `PRAGMA journal_mode` | `delete` | `delete` | Classic rollback journal |
| `PRAGMA page_size` / `encoding` | `4096` / `UTF-8` | `4096` / `UTF-8` | Identical schema across both DBs |
| `metadata` | `1` (`schema_version=7`, `custom_filter_increment=-10000`, `filter_count_signature=NULL`) | `1` (`7`, `-10000`, `NULL`) | Singleton row (`rowid = 1`) |
| `filter` / `rules_list` | `87` / `43` | `6` / `2` | Custom/user filter uses `filter_id = -2147483648` (`INT32_MIN`) |
| `diff_updates` / `filter_includes` | `42` / `0` | `0` / `0` | `42` subscribed standard filters track incremental patches |
| `filter_group` / `filter_group_localisation` | `8` / `308` | `2` / `34` | Group `0` / `-2147483648` = `Custom filters` |
| `filter_tag` / `filter_tag_localisation` | `71` / `3124` | `1` / `34` | E.g., `purpose:ads`, `purpose:privacy`, `purpose:general` |
| `filter_filter_tag` | `246` | `5` | Many-to-many join |
| `filter_locale` / `filter_localisation` | `38` / `3872` | `0` / `161` | Multi-language metadata |

#### 2.2 Verbatim 12-Table SQLite DDL (`schema_version = 7`)

```sql
CREATE TABLE [metadata] (
    [rowid] INTEGER PRIMARY KEY,
    [schema_version] INTEGER NOT NULL,
    [custom_filter_increment] INTEGER NOT NULL,
    [filter_count_signature] TEXT
);

CREATE TABLE [filter_group] (
    [group_id] INTEGER NOT NULL PRIMARY KEY,
    [name] TEXT,
    [display_number] INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE [filter_tag] (
    tag_id INTEGER NOT NULL PRIMARY KEY,
    keyword TEXT
);

CREATE TABLE "filter" (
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

CREATE TABLE [rules_list] (
    [filter_id] INTEGER NOT NULL,
    [rules_text] TEXT,
    [disabled_rules_text] TEXT,
    [rules_count] INTEGER NOT NULL DEFAULT 0,
    [has_directives] BOOLEAN NOT NULL DEFAULT 1,
    [text_hash] TEXT,
    [integrity_signature] TEXT,
    CONSTRAINT [filter_id] UNIQUE (filter_id)
);

CREATE TABLE [diff_updates] (
    [filter_id] INTEGER NOT NULL,
    [next_path] TEXT, -- which path should be resolved next
    [next_check_time] INTEGER NOT NULL,
    CONSTRAINT [filter_id] UNIQUE (filter_id)
);

CREATE TABLE [filter_includes] (
    [row_id] INTEGER PRIMARY KEY,
    [filter_id] INTEGER NOT NULL,
    [absolute_url] TEXT NOT NULL,
    [body] TEXT NOT NULL,
    [rules_count] INTEGER NOT NULL,
    [body_hash] TEXT,
    [integrity_signature] TEXT
);
CREATE INDEX [filter_includes_filter_id] ON [filter_includes] ([filter_id]);

CREATE TABLE [filter_filter_tag] (
    [tag_id] INTEGER NOT NULL,
    [filter_id] INTEGER NOT NULL,
    CONSTRAINT [filter_filter_tag_pkey] PRIMARY KEY ([tag_id], [filter_id])
);

CREATE TABLE [filter_locale] (
    [filter_id] INTEGER NOT NULL,
    [lang] TEXT,
    CONSTRAINT [filter_locale_pkey] PRIMARY KEY ([filter_id], [lang])
);

CREATE TABLE [filter_localisation] (
    [filter_id] INTEGER NOT NULL,
    [lang] TEXT,
    [name] TEXT,
    [description] TEXT,
    CONSTRAINT [filter_localisation_pkey] PRIMARY KEY ([filter_id], [lang])
);

CREATE TABLE [filter_group_localisation] (
    [group_id] INTEGER NOT NULL,
    [lang] TEXT NOT NULL,
    [name] TEXT,
    CONSTRAINT [pkey] PRIMARY KEY ([group_id], [lang])
);

CREATE TABLE [filter_tag_localisation] (
    [tag_id] INTEGER NOT NULL,
    [lang] TEXT NOT NULL,
    [name] TEXT,
    [description] TEXT,
    CONSTRAINT [pkey] PRIMARY KEY ([tag_id], [lang])
);
```

#### 2.3 Embedded Migration History (`001-migration.sql` .. `007-migration.sql`)

| Version | File | Purpose / Schema Change |
|---:|---|---|
| `1` | `001-migration.sql` | Rebuilds `filter` table to drop `download_url` constraint |
| `2` | `002-migration.sql` | Adds `rules_list.rules_count` & backfills non-empty, non-`!`, non-`# ` line count via SQL `REPLACE` |
| `3` | `003-migration.sql` | Adds `filter.is_user_title`, `filter.is_user_description` (`DEFAULT 0`) |
| `4` | `004-migration.sql` | Adds `rules_list.has_directives` (`DEFAULT 1`), creates `filter_includes` + index `filter_includes_filter_id` |
| `5` | `005-migration.sql` | Adds `rules_list.text_hash` and `filter_includes.body_hash` (`TEXT`, BLAKE3 lowercase hex) |
| `6` | `006-migration.sql` | Adds `rules_list.integrity_signature` and `filter_includes.integrity_signature` (`TEXT`) |
| `7` | `007-migration.sql` | Adds `filter.integrity_signature` and `metadata.filter_count_signature` (`TEXT`) |

#### 2.4 Cryptographic Hash & Integrity Signature Specification (`blake3-1.8.2`)

| Artifact | Algorithm | Verified Input / Domain | Output |
|---|---|---|---|
| `rules_list.text_hash` | `BLAKE3` (unkeyed) | UTF-8 bytes of `rules_text` | `64`-char lowercase hex *(verified on `agflm_dns.db` `filter_id=1`: `3efbb663...bc9dddb`)* |
| `filter_includes.body_hash` | `BLAKE3` (unkeyed) | UTF-8 bytes of `body` | `64`-char lowercase hex |
| Derived Integrity Key | `BLAKE3::derive_key` | Context = **`"adguard-flm integrity signature v1"`** (`34` B), material = `config.integrity_key` | `32`-byte key (`manager + 0xe9..0x108`) |
| `metadata.filter_count_signature` | `BLAKE3::keyed_hash` | `b"filter_count:" \|\| count.to_le_bytes()` (`13 + 8 = 21` B) | `64`-char lowercase hex |
| `rules_list.integrity_signature` | `BLAKE3::keyed_hash` | `filter_id.to_le_bytes() \|\| rules_text.utf8()` (`0x180080231`, no delimiter or length prefix) | `64`-char lowercase hex |
| `filter_includes.integrity_signature` | `BLAKE3::keyed_hash` | `filter_id.to_le_bytes() \|\| body.utf8()` (`0x180080231`, shared with `rules_list`) | `64`-char lowercase hex |
| `filter.integrity_signature` | `BLAKE3::keyed_hash` | `i32_le(+0xdc) \|\| u64_le(len)+str(+0x38) \|\| u64_le(len)+str(+0x50) \|\| u8(+0xfe) \|\| u8(+0xfc) \|\| u8(+0xfd) \|\| u64_le(len)+str(+0x68) \|\| u64_le(+0xe0) \|\| u64_le(+0xe8) \|\| i32_le(+0xf8)` *(byte framing 100% verified @ `0x18007fa66`; exact field-to-offset names noted `UNVERIFIED` below)* | `64`-char lowercase hex |
| `GenerateRandomKey` output | CSPRNG hex | `32` random bytes (`256`-bit key) | `64`-char lowercase hex *(verified live)* |

#### 2.5 Diff Updates (`diff_updates`) & Patch Header Tokens

- **Live `next_path` pattern (`agflm_standard.db`, 42 rows):**
  `../patches/<filter_id>/<filter_id>-s-<unix_ts>-<interval_sec>.patch` (e.g., `../patches/1/1-s-1792059013-3600.patch` with `next_check_time = 1792062613 = 1792059013 + 3600`).
- **Directive tokens (`.rdata` `0x31B05A`):** `diff`, `name:`, `checksum`, `lines`, `h`, `m`, `s`, `.patch`, separators `-`, `_`.
- **Metadata header keys (`diff_path_provider.rs`):** `Title`, `Description`, `Version`, `Expires` (`days`/`day`/`d`, `hours`/`hour`/`hrs`/`hr`, `minutes`/`minute`/`min`, `seconds`/`second`/`sec`), `Homepage`, `TimeUpdated`, `Last modified`, `Diff-Path`, `License`, `Checksum`.
- **`AGOuterError` Integrity Code:** `FilterIntegrityCheckFailed = 20` (`"Filter integrity check failed for filter_id="`).

---

### 3. Control Flow, State Machine & Diagrams

```mermaid
flowchart TD
    UPD["Update Filter Check"] --> HAS{"diff_updates row & now >= next_check_time?"}
    HAS -- Yes --> GETP["Resolve relative next_path against download_url & fetch .patch"]
    GETP --> DIR["diff_directives_parser: validate name, checksum, lines count"]
    DIR -- "OK" --> RCS["rcs_diff_apply(base_lines, patch_lines)"]
    RCS -- "OK" --> INC["Process !#include (same-origin / file-from-file only)"]
    DIR -- "Broken/Mismatch" --> FULL["Fallback: full filter download"]
    RCS -- "Line Bounds Error" --> FULL
    HAS -- No --> FULL

    FULL --> INC
    INC --> HASH["Compute BLAKE3 text_hash / body_hash (64-char hex)"]
    HASH --> KEY{"config.integrity_key set?"}
    KEY -- Yes --> SIGN["derive_key('adguard-flm integrity signature v1', key) -> keyed_hash sigs + filter_count_signature"]
    KEY -- No --> NULLS["Store integrity_signature = NULL"]
    SIGN --> DB[("SQLite (schema_version=7)")]
    NULLS --> DB
```

#### 3.1 Key Algorithms (Language-Agnostic Pseudocode)

```text
function derive_integrity_key(integrity_key_str):
    return blake3_derive_key("adguard-flm integrity signature v1", integrity_key_str.utf8())

function sign_filter_count(derived_key, filter_count_u64):
    h = blake3_new_keyed(derived_key)
    h.update(b"filter_count:")
    h.update(filter_count_u64.to_le_bytes())
    return h.finalize().to_lower_hex()

function validate_include_url(root_url, include_url):
    resolved = resolve_url(root_url, include_url)
    if resolved.scheme == "file" and root_url.scheme != "file":
        return ERR("file scheme can be included only from file scheme")
    if origin(resolved) != origin(root_url):
        return ERR("Included filter must have the same origin with the root filter")
    if resolved == root_url:
        return ERR("Trying to include root_filter into itself")
    return OK(resolved)

function rules_count_sql_backfill(rules_text): // 002-migration.sql
    s = "" if len(rules_text) == 0 else "\n" + rules_text
    repeat 10 times: s = s.replace("\n\n", "\n")
    s = s.replace("\n!", "").replace("\n# ", "")
    return s.count("\n")
```

#### 3.2 Thread Safety, Locking & Lifetime
- `AdGuardFLM.dll` guards the SQLite connection and derived `integrity_key` inside the manager struct behind a Rust `Mutex` (error variant `AGOuterError::Mutex = 17`).
- Migrations execute sequentially against `metadata.schema_version` (`0 -> 1 -> ... -> 7`) when `auto_lift_up_database = true` or via explicit `LiftUpDatabase` (`FfiMethod = 14`).
- `integrity_signature` verification fails closed with `FilterIntegrityCheckFailed (20)` (carrying offending `filter_id`) when `integrity_key` is configured and a row signature mismatches or is tampered with.

---

### 4. Edge Cases, Workarounds & Failure Modes

| Condition / Failure | Observed Handling / Fallback | Impact if Omitted |
|---|---|---|
| `!#include` uses `file://` from an `http(s)://` root filter | Rejected (`"file" scheme can be included only from "file" scheme`) | Local file disclosure / SSRF into local disk |
| `!#include` points to a different origin than root filter | Rejected (`"Included filter must have the same origin with the root filter"`) | Cross-origin rule injection |
| Cyclic self-include (`include == root_url`) | Rejected (`"Trying to include root_filter \"\" into another filter"`) | Infinite recursion / OOM |
| Patch file is empty or missing `name:` | Rejected by `diff_directives_parser` (`Cannot preprocess patch` / `Patch is broken`) | Corrupts stored filter rules |
| Patch actual line count `!=` header `lines:` count | Rejected with mismatch error | Truncated / silently corrupted rule list |
| RCS diff references line beyond base file length | Rejected with `Wrong diff. Request base file line X, but it only has Y lines` | Out-of-bounds panic or corrupted list |
| `SignAllData` / `VerifyIntegrity` called with empty `integrity_key` | Returns explicit error (`integrity_key is required for ...`) | Unsigned DB falsely treated as verified |
| `integrity_key` omitted on default desktop install | All `integrity_signature` & `filter_count_signature` columns stored as `NULL` | Blocks normal desktop installs lacking key |
| Fast path for filters with no `!#if`/`!#include` | `rules_list.has_directives = 0` skips full directive preprocessor (`42/43` standard filters!) | Unnecessary CPU cost on every startup |
| Non-filter HTTP body (HTML error page, PNG, GIF, PDF) | Magic sniffers (`<!doctype`, `?xml`, `<html`, PNG/GIF87a/GIF89a/`%PDF-`) return `FilterContentIsLikelyNotAFilter (14)` | Overwrites valid rules with ISP captive portal HTML |

---

### 5. Clean-Room Open-Source Design Spec

- **Module Boundaries:**
  1. `flm_storage`: SQLite schema manager (`schema_version = 7`, 12 tables, numbered SQL migrations `001..007`, repository layer).
  2. `flm_diff`: `Diff-Path` relative URL resolver, `diff` directive header parser (`name`, `checksum`, `lines`, interval), RCS line-patch applier with strict bounds checking, and automatic fallback to full download on any patch error.
  3. `flm_include_guard`: enforces same-origin check and forbids `file://` inclusion from non-`file://` roots plus cycle detection.
  4. `flm_integrity`: `BLAKE3` unkeyed content hashing (`text_hash`/`body_hash`) + optional `BLAKE3::derive_key("adguard-flm integrity signature v1", key)` keyed signatures covering `filter_count`, `rules_list`, `filter_includes`, and `filter` metadata.
- **Intentional Redesigns:** Enable SQLite `WAL` mode (instead of `delete`) for better concurrent read responsiveness during filter updates; add explicit foreign keys (`ON DELETE CASCADE`) on `rules_list`, `diff_updates`, and `filter_includes` referencing `filter(filter_id)`.

---

### 6. Verification Test Vectors & Acceptance Criteria

| # | Input | Expected Output |
|---:|---|---|
| 1 | `BLAKE3(agflm_dns.db rules_list[filter_id=1].rules_text)` | `"3efbb663b8ed064e8ca9b572809edb27f4bf85d093e1e8b74a0f4b5cdbc9dddb"` (exact live match!) |
| 2 | `derive_key("adguard-flm integrity signature v1", key)` | Deterministic 32-byte BLAKE3 derived key |
| 3 | `sign_filter_count(dk, 87)` | `hex64(blake3::keyed_hash(dk, b"filter_count:" \|\| 87u64.to_le_bytes()))` |
| 4 | `!#include file:///etc/passwd` inside `https://example.com/list.txt` | Rejected (`file` scheme restriction) |
| 5 | `!#include https://evil.com/x.txt` inside `https://example.com/list.txt` | Rejected (same-origin restriction) |
| 6 | Patch with `lines: 10` header but `9` body lines | Rejected by `diff_directives_parser` |
| 7 | RCS diff requesting base line `500` on `400`-line file | Rejected with `Wrong diff` error; triggers full download fallback |
| 8 | Downloaded filter body starts with `%PDF-` or `<!doctype` | Rejected with `FilterContentIsLikelyNotAFilter (14)` |
| 9 | `VerifyIntegrity` with `integrity_key = ""` | Error: `"integrity_key is required for verify_integrity"` |
| 10 | `agflm_standard.db` filter `1` `next_path` | `"../patches/1/1-s-1792059013-3600.patch"`, `next_check_time = 1792062613` |

**Checklist:**
- [ ] Exact 12-table SQLite schema (`schema_version = 7`) and numbered migrations (`001..007`).
- [ ] `BLAKE3` content hashing (`text_hash`, `body_hash`) verified against live DB.
- [ ] `BLAKE3::derive_key` + `keyed_hash` integrity signing for `filter_count`, `rules_list`, `filter_includes`, `filter`.
- [ ] Same-origin & `file://` `!#include` guards + non-filter HTTP body magic sniffer.

---

### 7. UI / AI Studio Contract

| Key / Control | Type | Default | Valid Range / Enum | Notes / Error States |
|---|---|---|---|---|
| `flm.schema_version` | `int32` | `7` | read-only | Stored in `metadata.schema_version` |
| `flm.default_expires_sec` | `int32` | `43200` (12 h standard) | `> 0` | Observed `43200` in `agflm_standard.db` |
| `flm.integrity_key` | `string?` | `null` | arbitrary secret | Enables BLAKE3 keyed integrity signatures |
| `flm.auto_lift_up_database` | `bool` | `true` | `true` / `false` | Auto-runs pending SQL migrations |
| `flm.ignore_expires_for_local_urls` | `bool` | `false` | `true` / `false` | Local `file://` filter refresh behavior |
| `flm.integrity_error` | `AGOuterError` | `None (0)` | `FilterIntegrityCheckFailed (20)` | Includes failing `filter_id` |

---

### 8. Open Questions, Known Gaps & Hand-Off Notes

- **`UNVERIFIED` — Exact `rcs_diff\mod.rs` line-command loop (`a`/`d` edit commands):** Source path, error format strings, and `diff_directives` header tokens are verified; `sha1-0.10.6` is compiled in and `"Invalid checksum given: , expected: "` exists in `FilterParserError`, while `filter.checksum` holds 22-char base64 (`16` B MD5 per ABP `! Checksum:` spec). Exact patch checksum algorithm (`SHA-1` vs `MD5`) was not traced at instruction level.
- **`UNVERIFIED` — Exact `Filter` struct field-to-offset names inside `flm_sign_filter_metadata` (`0x18007fa66`):** The exact byte-level `BLAKE3::keyed_hash` framing (`4B + (8+s1) + (8+s2) + 3×1B + (8+s3) + 2×8B + 4B`) is verified directly from disassembly, while the `SELECT` row-loader mapping offsets `+0x38/+0x50/+0x68/+0xe0/+0xe8/+0xf8/+0xfc/+0xfd/+0xfe` to specific SQL columns (`title`/`download_url`/`version`, `is_enabled`/`is_installed`/`is_trusted`, `last_update_time`/`last_download_time`, `group_id`) was not traced yet. (`rules_list`, `filter_includes`, and `filter_count_signature` framings are **100% verified**!)
- **Cross-Phase References:** `flm_call_protobuf` (`36` FFI commands), `FiltersCompilationPolicy`, and `!#if`/`!#else`/`!#endif`/`!#include` expression parser → **`6.2`**.

---

## Micro-Phase `6.2` — FLM Protobuf-over-FFI (`flm_call_protobuf`), Compilation & `!#if`/`!#include` Directives
- **Status:** `[x] Verified` | **Depth:** `Spec Ready`
- **Targets:**
  - `x64\AdGuardFLM.dll` — SHA-256: `62EA163AEBF5237D8CCBFC125961BFFF81261BE4137FB96BF18E4E3D0336688D` (`adguard-flm/2.6.2`)
  - `AdGuard.FilterListManager.dll` — *(managed Protobuf/FFI wrapper: `ProtobufInterop`, `ProtobufBridge`, `FfiMethod`, `FilterListManager.*`)*

### 1. Observed Anchors & Symbol Map

Every native address/module referenced by this micro-phase is mapped below. All remaining sections use semantic names (with raw VAs only once where helpful).

| Export / Address / Module | Suggested Semantic Name | Binary | Signature / Purpose | Verification Source |
|---|---|---|---|---|
| `flm_get_constants` (`0x18001270A`) | `flm_get_constants` | `AdGuardFLM.dll` | Copies 16-byte `FLMConstants` from `0x180315810` (`MOVAPS`/`MOVUPS`) | Disasm + PE bytes |
| `flm_default_configuration_protobuf` (`0x180012012`) | `flm_default_configuration_protobuf` | `AdGuardFLM.dll` | Returns `RustResponse*` containing serialized default `Configuration` Protobuf | Export table + P/Invoke |
| `flm_generate_random_key_protobuf` (`0x180012534`) | `flm_generate_random_key_protobuf` | `AdGuardFLM.dll` | Returns `RustResponse*` containing `GenerateRandomKeyResponse` Protobuf | Export table + P/Invoke |
| `flm_init_protobuf` (`0x18001213A`) | `flm_init_protobuf` | `AdGuardFLM.dll` | `(pConfig, configLen) -> RustResponse*` (`Discriminant = 1` holds opaque handle ptr) | Export table + P/Invoke |
| `flm_call_protobuf` (`0x18000ED36`) | `flm_call_protobuf` | `AdGuardFLM.dll` | `(pHandle, ffiMethod, pInput, inputLen) -> RustResponse*`; jumps via table `0x180318248` (`36` entries) | Disasm + P/Invoke |
| `flm_free_response` (`0x18001249D`) | `flm_free_response` | `AdGuardFLM.dll` | Drops inner `Vec<u8>` buffer (only when `discriminant == 0`), frees `0x20`-byte `RustResponse` | Disasm |
| `flm_free_handle` (`0x1800126D9`) | `flm_free_handle` | `AdGuardFLM.dll` | Calls destructor (`0x180005839`), frees `0x128`-byte (align `8`) manager handle | Disasm |
| `crates\filter-list-manager\src\filters\parser\boolean_expression_parser.rs` | `flm_bool_expr_parser` | `AdGuardFLM.dll` | Evaluates `!#if` expressions with `!`, `&&`, `\|\|`, `(`, `)`, `true`, `false` | `.rdata` (`0x31ACFE`) |
| `crates\filter-list-manager\src\filters\parser\conditional_directives_processor.rs` | `flm_conditional_directives` | `AdGuardFLM.dll` | Processes `!#include`, `!#if`, `!#else`, `!#endif` | `.rdata` (`0x31AF60`) |
| `crates\filter-list-manager\src\filters\parser\filter_compiler.rs` | `flm_filter_compiler` | `AdGuardFLM.dll` | Compiles root filter + squashed `!#include` bodies using `FiltersCompilationPolicy.Constants` | `.rdata` (`0x31B1D6`) |
| `crates\filter-list-manager\src\filters\parser\rule_lines_collector.rs` | `flm_rule_lines_collector` | `AdGuardFLM.dll` | Collects active rule lines, performs non-filter magic sniffing (`<!doctype`, `?xml`, PNG, GIF, `%PDF-`) | `.rdata` (`0x31B79E`) |

---

### 2. Byte-Level Data Structures, Enums & Wire/IPC Contracts

#### 2.1 `FLMConstants` (`16` B @ `0x180315810`) & `RustResponse` (`0x20` B)

| Struct | Offset | Size | Type | Field | Value / Meaning |
|---|---:|---:|---|---|---|
| `FLMConstants` | `+0x00` | `4` B | `int32` | `UserRulesId` | **`-2147483648`** (`0x80000000`, `INT32_MIN`) |
| `FLMConstants` | `+0x04` | `4` B | `int32` | `CustomGroupId` | **`-2147483648`** (`0x80000000`, `INT32_MIN`) |
| `FLMConstants` | `+0x08` | `4` B | `int32` | `SpecialGroupId` | **`0`** (`0x00000000`) |
| `FLMConstants` | `+0x0C` | `4` B | `int32` | `SmallestFilterId` | **`-2000000000`** (`0x88CA6C00`) |
| `RustResponse` | `+0x00` | `8` B | `uintptr` | `ResultDataLen` | Byte length of Protobuf buffer (`len <= cap` asserted in `flm_free_response`) |
| `RustResponse` | `+0x08` | `8` B | `uintptr` | `ResultDataCapacity` | Allocation capacity of inner Rust `Vec<u8>` |
| `RustResponse` | `+0x10` | `8` B | `IntPtr` | `PResultData` | Pointer to serialized Protobuf bytes or opaque `FLMHandlePointer` |
| `RustResponse` | `+0x18` | `1` B | `bool` | `FfiError` | `true` if FFI call trapped/returned fatal error envelope |
| `RustResponse` | `+0x19` | `1` B | `uint8` | `Discriminant` | `0 = RustBuffer` (freed by `flm_free_response`), `1 = FLMHandlePointer` (freed by `flm_free_handle`) |

#### 2.2 Complete `FfiMethod` Enum (`0..35`, `36` commands, `AdGuard.FilterListManager.dll`)

| ID | Method | ID | Method | ID | Method |
|---:|---|---:|---|---:|---|
| `0` | `InstallCustomFilterList` | `12` | `FetchFilterListMetadata` | `24` | `GetActiveRulesRaw` |
| `1` | `EnableFilterLists` | `13` | `FetchFilterListMetadataWithBody` | `25` | `GetFilterRulesAsStrings` |
| `2` | `InstallFilterLists` | `14` | `LiftUpDatabase` | `26` | `SaveRulesToFileBlob` |
| `3` | `DeleteCustomFilterLists` | `15` | `GetAllTags` | `27` | `GetDisabledRules` |
| `4` | `GetFullFilterListById` | `16` | `GetAllGroups` | `28` | `SetProxyMode` |
| `5` | `GetStoredFiltersMetadata` | `17` | `ChangeLocale` | `29` | `GetRulesCount` |
| `6` | `GetStoredFilterMetadataById` | `18` | `PullMetadata` | `30` | `VerifyIntegrity` |
| `7` | `SaveCustomFilterRules` | `19` | `UpdateCustomFilterMetadata` | `31` | `SignAllData` |
| `8` | `SaveDisabledRules` | `20` | `GetDatabasePath` | `32` | `SignAllDataWithNewKey` |
| `9` | `UpdateFilters` | `21` | `GetDatabaseVersion` | `33` | `GenerateRandomKey` |
| `10` | `ForceUpdateFiltersByIds` | `22` | `InstallCustomFilterFromString` | `34` | `Init` |
| `11` | `UpdateFiltersByIds` | `23` | `GetActiveRules` | `35` | `SpawnDefaultConfiguration` |

#### 2.3 Core Protobuf Schemas (Field Numbers Verified from `FilterListManager.*`)

| Message | Fields (`name = field_number`) |
|---|---|
| `Configuration` | `FilterListType=1`, `WorkingDirectory=2`, `Locale=3` *(default `"en"`)*, `DefaultFilterListExpiresPeriodSec=4` *(default `86400`)*, `FiltersCompilationPolicy=5`, `MetadataUrl=6`, `MetadataLocalesUrl=7`, `RequestTimeoutMs=8` *(default `60000`)*, `AutoLiftUpDatabase=9` *(default `true`)*, `RequestProxyMode=10` *(default `0`)*, `RequestCustomProxyAddr=11`, `AppName=12`, `Version=13`, `ShouldIgnoreExpiresForLocalUrls=14` *(default `false`)*, `IntegrityKey=15`, `FilterUpdateConcurrency=16` *(default `16`)*, `FilterUpdateDispatchDelayMs=17` *(default `60`)* |
| `GetActiveRulesRawRequest` | `FilterBy=1` (`RepeatedField<int32>` — list of filter IDs) |
| `FiltersCompilationPolicy` | `Constants=1` *(repeated string list supplied by host app)* |
| `FullFilterList` | `Id=1`, `GroupId=2`, `TimeUpdated=3`, `LastDownloadTime=4`, `Title=5`, `Description=6`, `Version=7`, `DisplayNumber=8`, `DownloadUrl=9`, `SubscriptionUrl=10`, `Tags=11`, `Expires=12`, `IsTrusted=13`, `IsCustom=14`, `IsEnabled=15`, `IsInstalled=16`, `Homepage=17`, `License=18`, `Checksum=19`, `Languages=20`, `Rules=21` |
| `StoredFilterMetadata` | Same fields `1..20` without `Rules=21` |
| `FilterListRules` / `FilterListRulesRaw` | `FilterId=1`, `Rules=2`, `DisabledRules=3`, `RulesCount=4` |
| `ActiveRulesInfo` / `ActiveRulesInfoRaw` | `FilterId=1`, `GroupId=2`, `IsTrusted=3`, `Rules=4` |
| `DisabledRulesRaw` | `FilterId=1`, `Text=2` |
| `FilterListMetadata` | `Title=1`, `Description=2`, `TimeUpdated=3`, `Version=4`, `Homepage=5`, `License=6`, `Checksum=7`, `Url=8`, `RulesCount=9` |
| `FilterGroup` / `FilterTag` | `FilterGroup { Id=1, Name=2, DisplayNumber=3 }` / `FilterTag { Id=1, Keyword=2 }` |
| `UpdateFiltersRequest` | `IgnoreFiltersExpiration=1`, `LooseTimeout=2`, `IgnoreFiltersStatus=3` |
| `UpdateFiltersByIdsRequest` | `Ids=1`, `IgnoreFiltersExpiration=2`, `LooseTimeout=3`, `IgnoreFiltersStatus=4` |
| `ForceUpdateFiltersByIdsRequest` | `Ids=1`, `LooseTimeout=2` |
| `UpdateResult` | `UpdatedList=1`, `RemainingFiltersCount=2`, `FiltersErrors=3` |
| `UpdateFilterError` | `FilterId=1`, `Message=2`, `FilterUrl=3`, `HttpClientError=4` |
| `PullMetadataResult` | `AddedFilters=1`, `RemovedFilters=2`, `MovedFilters=3` (`MovedFilterInfo { PreviousId=1, NewId=2 }`) |
| `InstallCustomFilterListRequest` | `DownloadUrl=1`, `IsTrusted=2`, `Title=3`, `Description=4` |
| `InstallCustomFilterFromStringRequest` | `DownloadUrl=1`, `LastDownloadTime=2`, `IsEnabled=3`, `IsTrusted=4`, `FilterBody=5`, `CustomTitle=6`, `CustomDescription=7` |
| `SaveCustomFilterRulesRequest` | `Rules=1` |
| `SaveDisabledRulesRequest` | `FilterId=1`, `DisabledRules=2` |
| `SaveRulesToFileBlobRequest` | `FilterId=1`, `FilePath=2` |
| `SetProxyModeRequest` | `Mode=1`, `CustomProxyAddr=2` |
| `EnableFilterListsRequest` / `InstallFilterListsRequest` | `Ids=1`, `IsEnabled=2` / `IsInstalled=2` |
| `ChangeLocaleRequest` / `SignAllDataWithNewKeyRequest` | `SuggestedLocale=1` / `IntegrityKey=1` |

#### 2.4 Core Enums (`FilterListManager.*`)

| Enum | Values |
|---|---|
| `FilterListType` | `Standard = 0`, `Dns = 1`, `Misc = 2` |
| `RawRequestProxyMode` | `UseSystemProxy = 0`, `NoProxy = 1`, `UseCustomProxy = 2` |
| `FilterParserError` variants (`.rdata` `0x322...`) | `EmptyIf`, `UnbalancedElse`, `UnbalancedEndIf`, `UnbalancedIf`, `RecursiveInclusion`, `StackIsCorrupted`, `InvalidBooleanExpression`, `NoContent`, `SchemeIsIncorrect`, `Invalid checksum given: <given>, expected: <expected>` |
| `AGOuterError.ErrorOneofCase` (`0..20`) | `None=0`, `CannotOpenDatabase=2`, `NotADatabase=3`, `DatabaseBusy=4`, `DiskFull=5`, `EntityNotFound=6`, `PathNotFound=7`, `PathHasDeniedPermission=8`, `PathAlreadyExists=9`, `TimedOut=10`, `HttpClientNetworkError=11`, `HttpStrict200Response=12`, `HttpClientBodyRecoveryFailed=13`, `FilterContentIsLikelyNotAFilter=14`, `FilterParserError=15`, `FieldIsEmpty=16`, `Mutex=17`, `InvalidConfiguration=18`, `Other=19`, `FilterIntegrityCheckFailed=20` *(field `Message=1`)* |

---

### 3. Control Flow, State Machine & Diagrams

```mermaid
sequenceDiagram
    participant C as Managed Host (C#)
    participant B as ProtobufBridge
    participant R as AdGuardFLM.dll (Rust)
    participant P as Directive Compiler

    C->>R: flm_default_configuration_protobuf()
    R-->>C: RustResponse* (discriminant=0, Configuration bytes)
    C->>R: flm_free_response(resp)
    C->>R: flm_init_protobuf(configBytes, len)
    R-->>C: RustResponse* (discriminant=1, pHandle 0x128 B)
    C->>R: flm_free_response(resp)
    Note over C,R: Handle kept live; inner data NOT dropped when discriminant == 1

    C->>B: Invoke FfiMethod (0..35) + request Protobuf bytes
    B->>R: flm_call_protobuf(pHandle, method, pInput, inputLen)
    R->>R: Dispatch jump table 0x180318248 (if pHandle == null -> error)
    alt Filter compilation / update
        R->>P: conditional_directives (!#if / !#else / !#endif / !#include)
        P->>P: boolean_expression_parser (!, &&, ||, (), true, false)
        P-->>R: Compiled rules + squashed filter_includes
    end
    R-->>B: RustResponse* (discriminant=0, response Protobuf or FfiError=true)
    B->>B: Copy [PResultData..+ResultDataLen], decode Protobuf
    B->>R: flm_free_response(resp)

    C->>R: flm_free_handle(pHandle)
    R->>R: Drop manager & free 0x128 B (align 8)
```

#### 3.1 Key Algorithms (Language-Agnostic Pseudocode)

```text
function flm_call_wrapper(handle, method_id, req_msg):
    req_bytes = req_msg.encode_protobuf()
    resp_ptr = flm_call_protobuf(handle, method_id, req_bytes, len(req_bytes))
    try:
        resp = *resp_ptr
        if resp.discriminant != 0:
            throw UnexpectedResponseType
        buf = copy_bytes(resp.p_result_data, resp.result_data_len)
        if resp.ffi_error:
            throw decode_ag_outer_error(buf)
        return decode_response_for_method(method_id, buf)
    finally:
        flm_free_response(resp_ptr)

function eval_if_expression(expr, defined_constants):
    // Grammar supported by boolean_expression_parser.rs:
    // expr   := or_expr
    // or_expr := and_expr ("||" and_expr)*
    // and_expr := not_expr ("&&" not_expr)*
    // not_expr := "!" not_expr | atom
    // atom   := "true" | "false" | "(" expr ")" | IDENT (true iff IDENT in defined_constants)
    return parse_and_eval(expr, defined_constants)
```

#### 3.2 Thread Safety, Locking & Lifetime
- `flm_call_protobuf` returns a freshly heap-allocated `0x20`-byte `RustResponse`; the caller **must** pass it to `flm_free_response` exactly once (null pointers are safe no-ops in both `flm_free_response` and `flm_free_handle`).
- When `ResultDataLen > ResultDataCapacity` in `flm_free_response`, Rust intentionally panics (`0x180012501`) to prevent UB.
- `flm_call_protobuf` validates `pHandle != null` at entry (`0x18000ed6c`) and dispatches HTTP updates concurrently (`FilterUpdateConcurrency` + `FilterUpdateDispatchDelayMs`) on its embedded `tokio-1.45.0` runtime using User-Agent **`adguard-flm/2.6.2`**.

---

### 4. Edge Cases, Workarounds & Failure Modes

| Condition / Failure | Observed Handling / Fallback | Impact if Omitted |
|---|---|---|
| `pHandle == null` passed to `flm_call_protobuf` | Jumps to error path (`0x180011da5`) and returns `RustResponse` with `FfiError = true` | Null dereference crash |
| Caller calls `flm_free_response` on `Init` response | Checks `discriminant (+0x19) != 0` and skips dropping `PResultData` | Immediately frees live `0x128`-byte FLM handle (use-after-free) |
| Corrupt `RustResponse` (`len > cap`) | `flm_free_response` triggers explicit panic guard (`0x180012501`) | Heap corruption |
| Unknown `!#if` identifier | Evaluates to `false` (not in `FiltersCompilationPolicy.Constants`) | Includes wrong platform rules |
| Empty index before saving metadata | Returns error `"Empty index. You must fetch index before save!"` | Wipes local filter catalog |
| Disabled rules toggled by user | Stored separately in `rules_list.disabled_rules_text` (`SaveDisabledRules = 8`), keeping original `rules_text` intact | Lost user toggles after every filter update |
| `SaveRulesToFileBlob` (`26`) | Streams compiled active rules directly to disk path (`FilePath=2`) without huge managed-heap copies | High GC pressure on 350k+ rule filters |

---

### 5. Clean-Room Open-Source Design Spec

- **Module Boundaries:**
  1. `flm_ipc`: typed async RPC (or Protobuf-over-FFI if embedding a Rust core in C#/WPF) exposing the `36` operations grouped into: Catalog (`PullMetadata`, `ChangeLocale`, `GetAllGroups`/`Tags`), Lifecycle (`InstallFilterLists`, `EnableFilterLists`, `DeleteCustomFilterLists`, `InstallCustomFilterList`/`FromString`), Rules (`GetActiveRules`/`Raw`, `SaveCustomFilterRules`, `SaveDisabledRules`, `SaveRulesToFileBlob`), Updates (`UpdateFilters*`, `ForceUpdateFiltersByIds`), and Integrity (`GenerateRandomKey`, `SignAllData*`, `VerifyIntegrity`).
  2. `directive_compiler`: recursive-descent boolean parser (`!`, `&&`, `||`, `()`, `true`, `false`) evaluating `!#if` / `!#else` / `!#endif` against host-supplied `constants` + same-origin `!#include` expansion.
  3. `http_fetcher`: async HTTP client with configurable proxy mode (`UseSystemProxy=0`, `NoProxy=1`, `UseCustomProxy=2`), concurrency cap, dispatch delay, gzip decompression, and non-filter body sniffing.
- **Intentional Redesigns:** Prefer explicit typed IPC structs / gRPC or native Rust-to-UI channels if building single-language Rust/Tauri, eliminating manual `flm_free_response` pointer ownership rules.

---

### 6. Verification Test Vectors & Acceptance Criteria

| # | Input | Expected Output |
|---:|---|---|
| 1 | `flm_get_constants()` | `{ UserRulesId: -2147483648, CustomGroupId: -2147483648, SpecialGroupId: 0, SmallestFilterId: -2000000000 }` |
| 2 | `eval_if_expression("(adguard_app_windows \|\| windows) && !mac", {"windows"})` | `true` |
| 3 | `eval_if_expression("!(true && false)", {})` | `true` |
| 4 | `flm_free_response(nullptr)` / `flm_free_handle(nullptr)` | Safe no-op |
| 5 | `flm_free_response` with `discriminant = 1` | Frees `0x20`-byte wrapper only; leaves `p_result_data` untouched |
| 6 | `flm_call_protobuf(null, GetAllGroups, ...)` | Returns `RustResponse` with `FfiError = true` |
| 7 | `SaveDisabledRules(filter_id=2, ["\|\|foo.com^"])` | Updates `rules_list.disabled_rules_text`; `rules_list.rules_text` unchanged |
| 8 | `AGOuterError` HTTP `404` on filter fetch | `HttpStrict200Response (12)` with `StatusCode=404`, `Url` |

**Checklist:**
- [ ] All `7` C ABI exports and `RustResponse` (`0x20` B) ownership rules honored.
- [ ] All `36` `FfiMethod` commands (`0..35`) and `20` `AGOuterError` variants mapped.
- [ ] `!#if` / `!#else` / `!#endif` / `!#include` boolean grammar (`!`, `&&`, `||`, `()`, `true`, `false`) implemented.
- [ ] User-disabled rules persisted separately from downloaded `rules_text`.

---

### 7. UI / AI Studio Contract

| Key / Control | Type | Default | Valid Range / Enum | Notes / Error States |
|---|---|---|---|---|
| `flm.filter_list_type` | enum | `Standard (0)` | `0=Standard`, `1=Dns`, `2=Misc` | Selects catalog DB |
| `flm.request_proxy_mode` | enum | `UseSystemProxy (0)` | `0..2` | `UseSystemProxy`, `NoProxy`, `UseCustomProxy` |
| `flm.request_custom_proxy_addr` | `string` | `""` | proxy URL | Used when mode = `2` |
| `flm.request_timeout_ms` | `int32` | — | `> 0` | Per-filter download timeout |
| `flm.update_concurrency` | `int32` | — | `>= 1` | Max parallel filter updates |
| `flm.update_dispatch_delay_ms` | `int32` | — | `>= 0` | Stagger delay between update requests |
| `flm.compilation_constants` | `string[]` | host-supplied | `!#if` identifiers | Passed in `FiltersCompilationPolicy.Constants` |

---

### 8. Open Questions, Known Gaps & Hand-Off Notes

- **`UNVERIFIED` — Exact list of `!#if` constant strings passed by `Adguard.Service.dll`:** `AdGuardFLM.dll` accepts arbitrary strings via `FiltersCompilationPolicy.Constants`, and AdGuard's C# service assembly is SmartAssembly-obfuscated; standard AdGuard Windows constants (e.g., `adguard`, `adguard_app_windows`, `windows`) were not directly dumped from decrypted runtime C# strings.
- **Resolved this pass:** `flm_default_configuration_protobuf()` defaults (`en`, `86400 s`, `60000 ms`, `auto_lift_up=true`, `concurrency=16`, `dispatch_delay=60 ms`), `GetActiveRulesRawRequest.FilterBy` (`RepeatedField<int32>`), and full `FilterParserError` variant list are now **100% verified**!
- **Cross-Phase References:** `default.adg\settings.json`, Known Apps discovery, Tracker/Company DB, and `statistics.db` → **`6.3`**.

---

## Micro-Phase `6.3` — Settings Persistence, Known Apps Discovery, Tracker/Company DB & Statistics Engine
- **Status:** `[x] Verified` | **Depth:** `Spec Ready`
- **Targets:**
  - `C:\Program Files\AdGuard\default.adg` (`25,198,458` B; extracted `default_adg\settings.json` = `17,928,076` B, `FLM\agflm_standard.db`, `FLM\agflm_dns.db`, `Userscripts\*.json`)
  - `Adguard.Service.dll` — *(`StatisticsService`, `StatisticsDatabaseOpenHelper`, `CollectedStatisticsRuntimeBuffer`, `TrackersService`, `SettingsExportService`, `SettingsImportService`, `DefaultDatabaseOpenHelper`)*
  - `Adguard.Service.Models.dll` & `Adguard.Commons.dll` — *(`DomainsListType`, `ApplicationsListType`, `ApplicationInstalledCondition`, `Tracker`, `DataUsage`, `Traffic`, `Period`)*
  - `System.Data.SQLite.dll` (`364,376` B) & `AdGuard.Utils.dll` (`AdGuard.Utils.Orm.SQLiteOpenHelper`, `MappingController`)
  - Live data files: `C:\ProgramData\Adguard\adguard.db` (`23,318,528` B, ACL-protected), `C:\ProgramData\Adguard\statistics.db` (`16,384` B, encrypted SQLite)

### 1. Observed Anchors & Symbol Map

Every managed type/constant referenced by this micro-phase is mapped below. All remaining sections use semantic names.

| Managed Type / Member | Suggested Semantic Name | Binary | Signature / Purpose | Verification Source |
|---|---|---|---|---|
| `Adguard.Service.Database.DefaultDatabaseOpenHelper` | `encrypted_sqlite_open_helper` | `Adguard.Service.dll` | Extends `AdGuard.Utils.Orm.SQLiteOpenHelper`; `schemaVersion = 1`, passes static encryption passphrase to `System.Data.SQLite` *(passphrase omitted per clean-room policy)* | Reflection |
| `Adguard.Service.Database.ProtoDatabaseOpenHelper` | `proto_db_open_helper` | `Adguard.Service.dll` | Manages Protobuf-backed settings DB (`adguard_proto.db`) | Reflection |
| `Adguard.Service.Statistic.Implementations.StatisticsDatabaseOpenHelper` | `stats_db_open_helper` | `Adguard.Service.dll` | Runs `PRAGMA synchronous = NORMAL (1)` and `PRAGMA temp_store = MEMORY (2)` on `statistics.db` | Reflection |
| `Adguard.Service.Statistic.Implementations.StatisticsService` | `statistics_service` | `Adguard.Service.dll` | Queries stats by `Period (0..3)`, aggregates old buckets, clears stats, refreshes company/domain joins | Reflection |
| `Adguard.Service.Statistic.Implementations.StatisticsPreferencesService` | `stats_preferences_service` | `Adguard.Service.dll` | Persists `"collection_start_date"` + CRUD over `StatisticEntity` rows | Reflection |
| `Adguard.Service.Statistic.StatisticsCollectors.Implementations.CollectedStatisticsRuntimeBuffer` | `stats_runtime_buffer` | `Adguard.Service.dll` | Batches incoming `StatisticEntity` updates and flushes every **`120000 ms` (`2 min`)** | Reflection |
| `Adguard.Service.Statistic.StatisticsCollectors.Implementations.AdblockStatisticsCollectorService` | `adblock_stats_collector` | `Adguard.Service.dll` | Extracts `DataUsage`/`Traffic`/domain from `RequestFilteredMessage` | Reflection |
| `Adguard.Service.Statistic.StatisticsCollectors.Implementations.DnsStatisticsCollectorService` | `dns_stats_collector` | `Adguard.Service.dll` | Extracts stats from `DnsRequestFilteredMessage` under `AppUid = "dns"` | Reflection |
| `Adguard.Service.Statistic.StatisticsHelper` | `stats_helper` | `Adguard.Service.dll` | `DNS_STATISTICS_APP_UID = "dns"`, system dir list `["C:\Windows\system32", "C:\Windows"]`, timestamp fmt `"dd.MM.yyyy H:mm:ss"` | Reflection |
| `Adguard.Service.Companies.TrackersService` | `trackers_service` | `Adguard.Service.dll` | Flags domains in tracker category IDs **`{ 6, 101, 15 }`** (`626 + 14 + 2 = 642` of `3,330` trackers) | Reflection + JSON |
| `Adguard.Service.Settings.SettingsTransfer.Impl.SettingsExportService` / `SettingsImportService` | `settings_backup_service` | `Adguard.Service.dll` | Exports/imports settings bundle (`BACKUP_SETTINGS_FILE_NAME_PREFIX = "adguard_settings_"`) | Reflection |
| `Adguard.Commons.Locations` | `storage_locations` | `Adguard.Commons.dll` | Folder/file constants under `ProgramData\Adguard` (`FLM`, `Logs\service`, `agent`, `console`, `tools`, `host`, `update.dat`, `pending.dat`) | Reflection |

---

### 2. Byte-Level Data Structures, Enums & Wire/IPC Contracts

#### 2.1 `default.adg\settings.json` Top-Level Schema (`SchemeVersion = "1370"`, `ProtocolVersion = "2"`)

| Section / Key | Count / Type | Verified Defaults & Structure |
|---|---|---|
| `ProtectionSettings` | `18` keys | `IsAdBlockerEnabled=true`, `IsBrowsingSecurityEnabled=true`, `IsParentalControlEnabled=false`, `IsExtensionsEnabled=true`, `IsStealthModeEnabled=false`, `IsLanguagesFiltersAutoDetectionEnabled=true`, `IsAbpFiltersDetectionEnabled=true`, `IsPopupNotificationsEnabled=true`, `IsSoundNotificationsEnabled=true`, `IsAnonymousStatisticEnabled=false`, `IsLanguageSpecificFilteringEnabled=true`, `IsAnnoyancesBlockingEnabled=false`, `BasicProtectionEnabled=true`, `BlockSearchAdsAndSelfPromotion=true`, `UserRulesEnabled=true`, `RegionalFilters=[]`, nested `ParentalControlSettings` & `StealthModeSettings` |
| `StealthModeSettings` | `27` keys | `BlockTrackers=true`, `RemoveXClientDataHeader=true`, `SendDoNotTrackHeader=true`, `DisableWindowsTelemetry=true`, `TurnOffAdvertisingId=true`, `DisableWindowsRecall=true`, `DisableWindowsDefender=false`, `DisableWAPPushMessageRoutingService=false`, `BlockThirdPartyCookies=false`, `BlockFirstPartyCookies=false`, `DisableThirdPartyCache=false`, `BlockWebRtc=false`, `BlockBrowserPushApi=false`, `BlockBrowserLocationApi=false`, `BlockBrowserJava=false`, `StripUrl=false`, `HideSearchQueries=false`, `RemoveReferrerFromThirdPartyRequests=false`, `HideUserAgent=false`, `HideIp=false`, `BlockThirdPartyAuthorization=false`, `AntiDpiConfiguration { Enabled=false, ClientHelloSplitFragmentSize=1, HttpSplitFragmentSize=1, HttpSpaceJuggling=false, ClientHelloSplitStrategy=0 }` |
| `ParentalControlSettings` | `5` keys | `IsSafeSearchEnabled=true`, `IsBlockExecutablesDownloadEnabled=true`, `BlockAdultWebsites=true`, `Password=null`, `ManagedUsers=null` |
| `NetworkSettings` | `8` keys | `FilteringMode="Driver"`, `IsFilterHttpsEnabled=false`, `FilterEvCertificates=true`, `IsWfpDriverEnabled=true`, `AdguardProxyPort=49037`, `FilteredApplications=[]`, `ProxySettings { ProxySettingsType="SystemDefault", ProxyPort=8080 }`, `CertificateInstallUrl=null` |
| `AnnoyancesSettings` | `5` keys | All `true`: `BlockCookieNotices`, `BlockPopups`, `BlockMobileAppBanners`, `BlockWidgets`, `BlockOtherAnnoyances` |
| `DnsSettings` | `4` keys | `IsEnabled=true`, `DnsFiltersEnabled=true`, `SelectedDnsServer { Uid="", Name="System", Address="" }`, `CustomDnsServers=[]` |
| `StatisticsSettings` | `1` key | `StatisticsEnabled=true` |
| `GeneralSettings` | `9` keys | `IsAutoUpdateEnabled=true`, `IsShowUsefulAdEnabled=false`, `FiltersUpdatePeriod=0`, `DebugMode=false`, `IsTelemetryEnabled=false`, `IsRunOnStartup=true`, `UpdateChannel="Release"` (`Release=0`, `Beta=1`, `Nightly=3`) |
| `AppManagementSettings` / `UserscriptSettings` / `WizardSettings` | `1` key each | `FilterUnknownAppsByDefault=true`, `IsUserscriptDetectionEnabled=true`, `IsWizardNeeded=false` |
| `FilterSubscriptionSettings` | dict | `{"0": {"2": true}, "1": {"1": true}}` (enables Base filter `2` & DNS filter `1`) |
| `Companies` / `Trackers` / `PublicSuffixes` | `2,368` / `3,330` / `10,336` | `Company`: `{Id, Name, Description, Icon, Url, Localizations}`; `Tracker`: `{Id, Name, CategoryId, Url, CompanyId, Domains[]}` |
| `Userscripts\` (bundled JSON) | `4 × 2 = 8` files | `AdGuard Assistant`, `AdGuard Extra`, `Popup Blocker by AdGuard`, `Web of Trust` (Stable + Beta each) |

#### 2.2 All `28` `WindowsAdvancedSettings` Knobs (`{ Value, Enabled }`)

| Key | Default `Value` | Key | Default `Value` |
|---|---|---|---|
| `FilteringExcludePath` | `""` | `DnsFallbackMode` | `2` (`Custom`) |
| `EnablePopupNotifications` | `true` | `DnsCustomBootstraps` | `[]` |
| `AbpFiltersDetectionEnabled` | `true` | `DnsCustomFallbacks` | `[]` |
| `UseRedirectDriver` | `false` | `DnsExclusions` | `[]` |
| `ShowOnStart` | `false` | `BlockEch` | `false` |
| `FilterLocalhost` | `true` | `EnableFiltersUpdateNotifications` | `false` |
| `EnableHarWriting` | `false` | `FilterOnServiceStart` | `false` |
| `ShowQuic` | `false` | `ExcludeIpRanges` | `true` |
| `BlockJava` | `false` | `ExcludedIpRangesList` | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `224.0.0.0/3`, `255.255.255.255/32`, `fc00::/7`, `ff00::/8` |
| `DnsCustomTimeout` | `5000` (ms) | `WifiExclusionsDns` | `[]` |
| `DnsBlockingMode` | `1` (`NxDomain`) | `TcpFastOpenBlock` | `false` |
| `FilterSecureDns` | `false` | `BlockBrowserFlash` | `false` |
| `DnsCustomIpv4Address` | `""` | `DnsUseForExclusions` | `false` |
| `DnsCustomIpv6Address` | `""` | `DnsUseOnTimeout` | `false` |

#### 2.3 `DomainsListType`, `ApplicationsListType` (`150` Pre-Seeded Apps) & `DnsProviders` (`11`)

| Enum / List | Value | Name | Pre-Seeded Count / Notable Entries |
|---|---:|---|---|
| `DomainsListType` | `0` / `1` / `2` | `AdblockingAllowList` / `ParentalControlBlockList` / `ParentalControlAllowList` | `0` each |
| 〃 | `3` | `HttpsExclusions` | **`4,289`** entries (banking, pinned & sensitive hosts, e.g. `api.myteamspeak.com`) |
| 〃 | `4` / `7` | `EvExclusions` / `TrackingProtectionAllowList` | `0` (list `4` present, list `7` omitted in default JSON) |
| `ApplicationsListType` | `0` | `Browsers` | **`79`** (`77` `FilterHttps=true`; **only 2 `false`:** `Tor`, `Tor Browser`; **only 1 `TrustedRootCertificateAliases`:** `Yandex with voice assistant Alice` → `["ru"]`) |
| 〃 | `1` | `HttpFilteringExclusionsApps` | **`5`** (`Discord`, `Atom`, `Ubisoft Connect`, `Karing`, `Wand`/`WeMod`) |
| 〃 | `2` | `RouteExclusionsApps` | **`40`** (e.g., `iTunes`, `FilterHttps=false`) |
| 〃 | `3` | `HttpsFilteringApps` | **`26`** (all `FilterHttps=true`, e.g., `BitTorrent`) |
| `ConditionType` | `0` / `1` | `RegistryKey` / `FilePath` | Used in `InstalledConditions[]` (supports `%LOCALAPPDATA%`, `%PROGRAMFILES%`, `%APPDATA%`) |

- **`DnsFeatures` (`7` slugs):** `ad_blocking`, `encryption`, `secure`, `adult_content_blocking`, `no_logs`, `safe_search`, `unencrypted_dns`.
- **`DnsProviders` (`11` IDs):** `10000` System (`1`), `10001` AdGuard DNS (`5`: plain/`sdns://`/DoH/DoT/DoQ), `10005` AdGuard Family (`5`), `10028` AdGuard Non-filtering (`5`), `10009` Google (`3`), `10012` Cloudflare (`3`), `10024` Cloudflare Malware (`2`), `10026` Cloudflare Family (`2`), `10015` OpenDNS (`3`), `10017` OpenDNS Family Shield (`3`), `10019` Quad9 (`5`).

#### 2.4 Statistics Entities, `Period` Enum & Storage Files

| Entity / Enum | Exact Fields / Values |
|---|---|
| `StatisticEntity` (`11` fields) | `StatisticDateTime (DateTime)`, `AppUid (string)`, `DomainId (uint32)`, `SubdomainId (uint32)`, `CompanyId (uint32)`, `DownloadedBytes (uint64)`, `UploadedBytes (uint64)`, `SavedBytes (uint64)`, `AdsRequests (uint64)`, `TrackersRequests (uint64)`, `TotalRequests (uint64)` |
| `CompanyEntity` / `DomainEntity` | `CompanyEntity { Id (uint32), Uid (string), Name (string) }` / `DomainEntity { Id (uint32), DomainName (string) }` |
| `Period` (`StatisticsService` map) | `Day = 0` (`1d`), `Week = 1` (`7d`), `TwoWeeks = 2` (`14d`), `All = 3` *(unbounded)* |
| `Tracker` category IDs (`3,330` rows) | Top buckets: `4` (`1,667`), `6` (`626`), `2` (`294`), `8` (`203`), `11` (`109`), `7` (`101`), `0` (`71`), `9` (`71`), `5` (`63`), `3` (`43`), `12` (`30`), `10` (`21`), `101` (`14`), `1` (`11`), `13` (`3`), `15` (`2`), `14` (`1`). `TrackersService` matches **`{ 6, 101, 15 }`** (`642` entries). |
| Encrypted DB files (`ProgramData\Adguard`) | `adguard.db` (`23,318,528` B, **restricted ACL: denied to `Users`**), `statistics.db` (`16,384` B, **encrypted SQLite** — non-plaintext header `7f b6 cc a1 ...`), `FLM\agflm_standard.db`, `FLM\agflm_dns.db`. |

---

### 3. Control Flow, State Machine & Diagrams

```mermaid
flowchart TD
    BOOT["First Run / Missing DB"] --> DEF["Unpack default.adg (settings.json + FLM DBs + 8 Userscripts)"]
    DEF --> DB["Open adguard.db & statistics.db (encrypted System.Data.SQLite, schemaVersion=1)"]
    DB --> PRAG["statistics.db: PRAGMA synchronous=NORMAL (1), temp_store=MEMORY (2)"]
    DEF --> APPS["Scan 150 KnownApps via InstalledConditions (RegistryKey=0 / FilePath=1)"]

    REQ["RequestFilteredMessage / DnsRequestFilteredMessage"] --> COL["StatisticsCollector: map host -> Domain + Subdomain + Company (TrackersService)"]
    COL --> APP["AppUid = app path/uid (or 'dns' for DNS stats)"]
    APP --> BUF["CollectedStatisticsRuntimeBuffer (in-memory batch)"]
    BUF -- "Timer 120,000 ms (2 min) or Dispose" --> FLUSH["Batch write StatisticEntity rows to statistics.db"]
    FLUSH --> AGG["AggregateOldStatistics() compacts aged buckets"]

    UI["UI Export / Import"] --> EXP["SettingsExportService -> adguard_settings_<stamp>.zip"]
    EXP --> IMP["SettingsImportService validates SchemeVersion (1370) & restores"]
```

#### 3.1 Key Algorithms (Language-Agnostic Pseudocode)

```text
function discover_known_apps(applications_lists):
    installed = []
    for category, apps in applications_lists:
        for app in apps:
            if any(check_condition(c) for c in app.InstalledConditions):
                installed.append(app)
    return installed

function check_condition(cond):
    path = expand_env_vars(cond.Pattern)   // %LOCALAPPDATA%, %PROGRAMFILES%, %APPDATA%
    if cond.Type == RegistryKey (0): return registry_key_exists(path)
    if cond.Type == FilePath (1):    return file_or_dir_exists(path)

function buffer_stat_entry(entry):
    lock(buffer_mutex):
        merge_into_bucket(buffer, key=(entry.date_bucket, entry.AppUid, entry.DomainId, entry.SubdomainId, entry.CompanyId))
    // Periodic timer fires every 120,000 ms (2 min) and on service shutdown (Dispose)
    on timer_or_dispose:
        batch = swap_buffer()
        stats_db.save_statistics(batch)
```

#### 3.2 Thread Safety, Locking & Lifetime
- `StatisticsService` synchronizes reads/writes/aggregations behind a static lock object.
- `CollectedStatisticsRuntimeBuffer` accumulates high-frequency HTTP & DNS filtering events in memory and flushes every `120,000 ms` (and on `Dispose`), avoiding per-request SQLite write contention.
- `adguard.db` is ACL-restricted to `SYSTEM`/`Administrators` (preventing unprivileged user-mode tampering with service configuration).

---

### 4. Edge Cases, Workarounds & Failure Modes

| Condition / Failure | Observed Handling / Fallback | Impact if Omitted |
|---|---|---|
| High request rate during browsing | `CollectedStatisticsRuntimeBuffer` batches writes for `120 s` + `synchronous=NORMAL` / `temp_store=MEMORY` | Heavy disk thrash / service latency |
| `Tor` / `Tor Browser` discovered in `Browsers` | Shipped with `FilterHttps = false` (`2` of `79` browsers) | Breaks Tor anonymity / certificate pinning |
| `Yandex with voice assistant Alice` | Ships `TrustedRootCertificateAliases = ["ru"]` | Certificate trust mismatch with Yandex root config |
| Private/LAN/multicast/broadcast traffic | Excluded by default via `ExcludedIpRangesList` (`10/8`, `172.16/12`, `192.168/16`, `224/3`, `255.255.255.255/32`, `fc00::/7`, `ff00::/8`) | Intercepts local router/NAS/mDNS traffic unnecessarily |
| Unprivileged process attempts to read `adguard.db` | Denied by NTFS ACL (`Access is denied`) | Local user tampering with filtering settings |
| Company/tracker catalog updated after stats recorded | `UpdateCompaniesAndDomainsForExistingStatistics()` backfills IDs | Orphaned `"Unknown"` company labels on historical charts |

---

### 5. Clean-Room Open-Source Design Spec

- **Module Boundaries:**
  1. `settings_store`: versioned JSON/SQLite store (`SchemeVersion`, atomic temp-write + rename, strict NTFS ACLs) holding Protection, Stealth, Parental, Network, Annoyances, DNS, Statistics, and Advanced knobs.
  2. `known_apps_catalog`: declarative JSON catalog of apps (`ExecutableNames`, `InstalledConditions` with env-var expansion, `FilterHttps` default, `IsBrowser`, `Category`, `PublicIssueUrl`).
  3. `tracker_company_db`: hostname→(`Domain`, `Subdomain`, `Tracker`, `Company`, `CategoryId`) lookup powered by Public Suffix List (`10,336` entries).
  4. `statistics_engine`: in-memory batched collector (`120 s` flush timer + graceful shutdown flush), SQLite (`WAL` + `synchronous=NORMAL` + `temp_store=MEMORY`), `Period (Day/Week/TwoWeeks/All)` queries, and rollup aggregation.
  5. `backup_service`: portable ZIP export/import (`settings.json` + custom rules + metadata version check).
- **Intentional Redesigns:** Never embed a hardcoded DB encryption passphrase — rely on strict OS ACLs or Windows DPAPI (`ProtectedData`) for any secrets; keep `statistics.db` portable SQLite so users can inspect/export their own privacy stats freely.

---

### 6. Verification Test Vectors & Acceptance Criteria

| # | Input | Expected Output |
|---:|---|---|
| 1 | Parse `default.adg\settings.json` | `SchemeVersion="1370"`, `ProtocolVersion="2"`, `28` `WindowsAdvancedSettings`, `11` `DnsProviders`, `7` `DnsFeatures` |
| 2 | Count `ApplicationsLists` entries | `79 + 5 + 40 + 26 = 150` apps; exactly `2` browsers with `FilterHttps=false` (`Tor`, `Tor Browser`) |
| 3 | Count `DomainsLists["3"]` (`HttpsExclusions`) | `4,289` pre-seeded entries |
| 4 | Count `Companies` / `Trackers` / `PublicSuffixes` | `2,368` / `3,330` / `10,336` |
| 5 | `TrackersService` category filter `{6, 101, 15}` | Matches `626 + 14 + 2 = 642` tracker definitions |
| 6 | `CollectedStatisticsRuntimeBuffer` idle for `120 s` | Single batched transaction writes aggregated `StatisticEntity` rows |
| 7 | `StatisticsService.GetDnsStatistics(Period.Week)` | Filters `AppUid == "dns"` over trailing `7.00:00:00` |
| 8 | `settings.json` default `DnsBlockingMode` / `DnsFallbackMode` | `1` (`NxDomain`) / `2` (`Custom`), `DnsCustomTimeout = 5000 ms` |

**Checklist:**
- [ ] All `28` `WindowsAdvancedSettings` knobs and `default.adg` defaults modeled.
- [ ] `150` KnownApps catalog schema (`RegistryKey`/`FilePath` conditions + `FilterHttps` defaults) supported.
- [ ] `StatisticsService` (`Period 0..3`, `120 s` batch buffer, `"dns"` pseudo-app UID, `synchronous=NORMAL`, `temp_store=MEMORY`).
- [ ] Hardcoded DB encryption passphrase intentionally excluded in clean-room redesign.

---

### 7. UI / AI Studio Contract

| Key / Control | Type | Default | Valid Range / Enum | Notes / Error States |
|---|---|---|---|---|
| `stats.enabled` | `bool` | `true` | `true` / `false` | `StatisticsSettings.StatisticsEnabled` |
| `stats.period` | enum | `Day (0)` | `Day(0)`, `Week(1)`, `TwoWeeks(2)`, `All(3)` | Chart time-window selector |
| `settings.filtering_mode` | enum | `"Driver"` | `"Driver"` / manual proxy | `NetworkSettings.FilteringMode` |
| `settings.proxy_port` | `uint16` | `49037` | `1..65535` | `NetworkSettings.AdguardProxyPort` |
| `settings.filter_https` | `bool` | `false` | `true` / `false` | Master HTTPS MITM toggle |
| `settings.filter_ev_certs` | `bool` | `true` | `true` / `false` | Controls EV filtering |
| `settings.update_channel` | enum | `"Release"` | `Release(0)`, `Beta(1)`, `Nightly(3)` | `GeneralSettings.UpdateChannel` |
| `settings.exclude_ip_ranges` | `bool` | `true` | `true` / `false` | Controls `ExcludedIpRangesList` bypass |

---

### 8. Open Questions, Known Gaps & Hand-Off Notes

- **`UNVERIFIED` — Exact SQLite `CREATE TABLE` DDL inside `statistics.db` and `adguard.db`:** `statistics.db` is encrypted via `System.Data.SQLite` (non-SQLite header `7f b6 cc a1 ...`) and `adguard.db` has an NTFS ACL denying non-elevated reads. Exact ORM entity field shapes (`StatisticEntity`, `CompanyEntity`, `DomainEntity`) are verified verbatim, while physical column names/indexes/FKs inside the encrypted files were not dumped (and we intentionally do not extract or reproduce hardcoded encryption keys).
- **`UNVERIFIED` — Exact `AggregateOldStatistics()` retention cutoff (`MAX_STORING_LOG_DAYS`):** Method and `Period` map (`1d`, `7d`, `14d`, `All`) are verified, while the SmartAssembly-obfuscated numeric retention constant was not recovered.
- **`UNVERIFIED` — Exact ZIP archive layout emitted by `SettingsExportService`:** Filename prefix (`adguard_settings_`) verified from `Locations`; inner archive entry list was not recovered statically.
- **Track 6 Complete!** All `3` Track 6 micro-phases (`6.1`–`6.3`) are now `[x] Verified` | `Spec Ready`. Proceed next to Track 7 (**`7.1`** — Sciter Frontend Architecture, `73` Routes, `8` Wizard Steps & Bridge Services).

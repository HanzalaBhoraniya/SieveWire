# Track 4 — Content Filtering, Cosmetics, Scriptlets & Privacy (`AdguardCore.dll`)

> **Binaries:** `x64\AdguardCore.dll`, `Adguard.Core.dll`, `Adguard.Service.dll`, `Adguard.Commons.dll`

---

## Micro-Phase `4.1` — Filter Compiler (`AGFP*`) & URL/Network Matcher (`AGCApiPF*` / `UrlFilter`)
- **Status:** `[x] Verified` | **Depth:** `Spec Ready`
- **Targets:**
  - `x64\AdguardCore.dll` — SHA-256: `46326C682C582DB162B452774FC226DABDC0218161A7270B40192A00096FA3AC`
  - `Adguard.Core.dll` — SHA-256: `960158CE18DEE30FA6EDA4621F3B607E7E8644D55DA1493531E6305AD94CCD3F`

### 1. Observed Anchors & Symbol Map

Every native symbol referenced by this micro-phase is mapped below. All remaining sections use the semantic names (with raw VAs cited only once where helpful).

| Ghidra Symbol / Export | Suggested Semantic Name | Binary | Signature / Purpose | Verification Source |
|---|---|---|---|---|
| `AGFPDownloadAndCompile` (`0x180223810`) | `agfp_download_and_compile` | `AdguardCore.dll` | Export #42: `(url, fetch_cb, fetch_ctx, meta_cb, meta_ctx, out_cb, out_ctx, var_cb, var_ctx)` → `AGFPError*`; fetches, validates UTF-8, invokes compiler engine | Decompile |
| `AGFPPushDataChunk` (`0x1802240f0`) | `agfp_push_data_chunk` | `AdguardCore.dll` | Export #44: `(state, slice*)`; enforces cumulative size `< 0x3200001` (`50 MiB`) | Decompile |
| `AGFPErrorFree` (`0x1802240c0`) | `agfp_error_free` | `AdguardCore.dll` | Export #43: `(AGFPError*)`; frees URL string buffer + `0x10`-byte struct | Decompile |
| `AGCApiOpenPFHandle` (`0x1800bd890`) | `pf_open_handle` | `AdguardCore.dll` | Export #28: allocates `0x10`-byte refcounted handle wrapping core filter object | Decompile |
| `AGCApiClosePFHandle` (`0x1800bca70`) | `pf_close_handle` | `AdguardCore.dll` | Export #2: atomic strong/weak refcount decrement + virtual destroy + free | Decompile |
| `AGCApiPFAddRule` (`0x1801a5790`) | `pf_add_rule` | `AdguardCore.dll` | Export #29: validates rule type (returns `4` = `AGPFRR_BAD_RULE_TYPE` if rejected), inserts into rule store | Decompile |
| `AGCApiPFClearRule` (`0x1801a5c50`) | `pf_clear_rule` | `AdguardCore.dll` | Export #31: removes rule text from filter store and normalizes return status | Decompile |
| `AGCApiPFIsFiltered` (`0x1801a5d30`) | `pf_is_filtered` | `AdguardCore.dll` | Export #33: checks `DOCUMENT` whitelist mask `0x8780`, falls back to full match comparing generated `@@\|\|<host>^$document` rule | Decompile |
| `AGCApiPFMatchRule` (`0x1800bdba0`) | `pf_match_rule` | `AdguardCore.dll` | Export #34: parses URL & optional referrer, runs locked matcher, returns first match across `17` `RESULT_RULE_TYPE` slots | Decompile |
| `AGCApiNEMatchRule` (`0x1800bd830`) | `ne_match_rule` | `AdguardCore.dll` | Export #27: standalone network rule test helper | Decompile |
| `AGCApiPFChangeFilteringState` (`0x1801a5820`) | `pf_change_filtering_state` | `AdguardCore.dll` | Export #30: toggles per-host `@@\|\|<host>^$document` rule via vtable `+0x20` (add) / `+0x28` (clear) | Decompile |
| `FUN_180223710` | `agfp_validate_content` | `AdguardCore.dll` | Validates fetched filterlist buffer before compilation | Decompile (caller) |
| `FUN_1802266c0` | `agfp_compile_directives` | `AdguardCore.dll` | Preprocessor/include/conditional-directive driver taking fetch/meta/output/variable callbacks | Decompile |
| `FUN_18018d140` | `pf_match_url_locked` | `AdguardCore.dll` | Locks `pf+0x30`, checks recursion counter `pf+0x7c`, calls `urlfilter_match` | Decompile |
| `FUN_18018d200` | `pf_is_filtered_locked` | `AdguardCore.dll` | Locks `pf+0x30`, checks recursion counter `pf+0x7c`, calls `urlfilter_is_filtered` | Decompile |
| `FUN_18025b3d0` | `urlfilter_addrule` | `AdguardCore.dll` | Parses rule, enforces trusted-only mask `0x08680020`, allocates rule ID, indexes rule | Decompile |
| `FUN_18025e350` | `urlfilter_index_rule` | `AdguardCore.dll` | Inserts rule into primary bucket, `$badfilter` maps, and secondary `0x408`/`0x1002` table (`urlfilter+0x08`) | Decompile |
| `FUN_18025c780` | `urlfilter_clearrule` | `AdguardCore.dll` | Deletes rule from primary/secondary/badfilter tables (with 2-bit tombstone) and frees rule ID | Decompile |
| `FUN_180256690` | `clear_rule_by_shortcut` | `AdguardCore.dll` | Extracts shortcuts from rule and removes `(rule_id, filter_id)` entry from `rules_by_shortcut` | Decompile |
| `FUN_18025a6f0` | `place_rule_into_stripped_badfilters` | `AdguardCore.dll` | Stores non-decomposable `$badfilter` rule in exact stripped-text open-addressed map (`urlfilter+0x98`) | Decompile |
| `FUN_18025a4e0` | `place_rule_into_decomposable_badfilters` | `AdguardCore.dll` | Stores domain-list `$badfilter` rule keyed by domain-stripped pattern hash (`urlfilter+0xa0`) | Decompile |
| `FUN_180256c90` | `find_matching_badfilter` | `AdguardCore.dll` | Checks exact stripped map first, then decomposable map with domain match against request/referrer | Decompile |
| `FUN_18025ad00` | `search_by_domain` | `AdguardCore.dll` | Hash lookup in `rules_by_domain` (`bucket+0x10`) using `djb2_xor_hash`, delegates to `scan_rule_bucket` | Decompile |
| `FUN_18025ecc0` | `search_by_shortcuts` | `AdguardCore.dll` | Sliding 5-byte lowercase window lookup in `rules_by_shortcut` (quadratic probing, 2-bit control states) | Decompile |
| `FUN_180259980` | `scan_rule_bucket` | `AdguardCore.dll` | Iterates bucket rule IDs, deduplicates matched rules, runs `match_rule`, defers eviction of missing/invalid IDs | Decompile |
| `FUN_180258a20` | `match_rule` | `AdguardCore.dll` | Full predicate evaluation: ignored list → shortcut → 1p/3p → request type → domains → method → pattern → `$badfilter` | Decompile |
| `FUN_180257c00` | `is_rule_in_ignored_list` | `AdguardCore.dll` | Linear `memcmp` scan over `ctx+0xf0..0xf8` explicit ignore slice list | Decompile |
| `FUN_180259460` | `match_rule_pattern` | `AdguardCore.dll` | Dispatches pattern kind: `0`=wildcard, `1`=anchored, `2`=PCRE2 regex | Decompile |
| `FUN_180259f00` | `urlfilter_match_raw` | `AdguardCore.dll` | Builds request context (`0x310` B), invokes domain/shortcut/leftover matchers, returns raw `url` + `referrer` lists | Decompile |
| `FUN_18025d5a0` | `urlfilter_match` | `AdguardCore.dll` | Matches request + parses candidate rule (`kind==3`) + merges into `0x110`-byte `RESULT_RULE_TYPE[17]` output | Decompile |
| `FUN_18025e000` | `urlfilter_is_filtered` | `AdguardCore.dll` | Thin wrapper copying result from `urlfilter_is_filtered_impl` | Decompile |
| `FUN_18025e1a0` | `urlfilter_is_filtered_impl` | `AdguardCore.dll` | Calls `urlfilter_match_raw` + `urlfilter_merge_results`, sets trailing status byte at `+0x110` | Decompile |
| `FUN_180292c40` | `urlfilter_merge_results` | `AdguardCore.dll` | Counts & allocates `17` `RESULT_RULE_TYPE` slots, routes referrer rules to slot `1`, sorts slots `0`/`1`, runs 6 post-processors | Decompile |
| `FUN_18025b080` | `djb2_xor_hash` | `AdguardCore.dll` | `h = 0x1505; for b: h = (h * 0x21) ^ (int8)b` | Decompile |
| `FUN_18025c170` | `urlfilter_applyredirect` | `AdguardCore.dll` | Checks `is_redirect_rule (0x40000)`, resolves resource handle via `redirect_resource_lookup` | Decompile |
| `FUN_18028d660` | `redirect_resource_lookup` | `AdguardCore.dll` | Indexes `*(registry+0x28)` with stride `0xa8` (`168` B), copies `32` B (body/MIME slices) + `1` B flag | Decompile |
| `FUN_1802688b0` | `urlfilter_applyredirect_unparsed` | `AdguardCore.dll` | Compiles temporary `urlfilter_t` with `$badfilter` regex (`0x1807a2668`) to parse & extract redirect rule slice | Decompile |
| `FUN_1802e5df0` | `rulecommon_extract_regex_shortcut` | `AdguardCore.dll` | Parses regex with PCRE2 flags and extracts longest literal shortcut string | Decompile |
| `FUN_180265c50` | `urlfilter_parse_rule` | `AdguardCore.dll` | Parses raw rule string into tagged union (`kind==3` for network/URL rule) | Decompile (caller) |
| `FUN_1802941d0` / `FUN_180294160` | `rule_store_acquire` / `rule_store_release` | `AdguardCore.dll` | Acquires / releases reference to rule object by numeric `rule_id` | Decompile (caller) |
| `FUN_180294500` / `FUN_180294650` | `rule_store_insert` / `rule_store_free` | `AdguardCore.dll` | Inserts parsed rule (`0`=ok, `1`=dup/skip, `2`=error) / frees rule ID slot | Decompile (caller) |
| `FUN_1802e62f0` | `match_domain_set` | `AdguardCore.dll` | Matches host against include/exclude `from`/`domain` or `to`/`denyallow` sets | Decompile (caller) |
| `FUN_1802e2240` | `match_http_method` | `AdguardCore.dll` | Matches lowercase HTTP method string against `$method=` constraint | Decompile (caller) |
| `FUN_18036ba50` | `pcre2_match_rule` | `AdguardCore.dll` | Executes compiled PCRE2 regex pattern against URL | Decompile (caller) |
| `FUN_18025b870` | `bucket_insert_rule` | `AdguardCore.dll` | Inserts parsed rule into domain / shortcut / leftovers bucket (dispatch heuristic `UNVERIFIED`) | Decompile (caller) |
| `FUN_180292fc0` / `FUN_180292c00` | `classify_result_rule_types` / `basic_rule_cmp` | `AdguardCore.dll` | Maps matched rule to `RESULT_RULE_TYPE` indices / comparator for slots `0` and `1` (internals `UNVERIFIED`) | Decompile (caller) |
| `FUN_180291d80`, `FUN_180291cc0`, `FUN_180292000`, `FUN_1802925d0`, `FUN_180291e00`, `FUN_180292550` | `merge_post_pass_1..6` | `AdguardCore.dll` | Six post-processing passes in `urlfilter_merge_results` (internals `UNVERIFIED`) | Decompile (caller) |
| `DAT_1807a2668` | `BADFILTER_STRIP_REGEX` | `AdguardCore.dll` | `37`-byte regex literal: `\b(badfilter,|,badfilter|badfilter)\b` | `.rdata` / Decompile |

> **Note:** Source file anchors observed in `.rdata`: `filtering\common\rulecommon.cpp`, `filtering\common\rulecommon_app.cpp`, `filtering\urlfilter\src\urltransform.cpp`.

---

### 2. Byte-Level Data Structures, Enums & Wire/IPC Contracts

#### 2.1 Filterlist Compiler (`AGFilterlistProcessor`) Structs & Enums

**`AGFPErrorCode` (`Int32`, `Adguard.Core.dll`):**

| Value | Hex | Name | Meaning |
|---:|---|---|---|
| `0` | `0x0` | `AGFPE_URL` | Invalid filter URL |
| `1` | `0x1` | `AGFPE_FETCH` | Fetch callback missing/failed or content validation failed |
| `2` | `0x2` | `AGFPE_INCLUDE_CYCLE` | Circular `!#include` directive detected |
| `3` | `0x3` | `AGFPE_EXPRESSION` | Invalid `!#if` boolean expression |
| `4` | `0x4` | `AGFPE_LINE_CONTINUATION` | Malformed line continuation |
| `5` | `0x5` | `AGFPE_UNBALANCED_IF` | Unclosed `!#if` directive |
| `6` | `0x6` | `AGFPE_UNBALANCED_ENDIF` | Stray `!#endif` directive |
| `7` | `0x7` | `AGFPE_UNBALANCED_ELSE` | Stray `!#else` directive |

**`AGFPError` (`Sequential`, Pack=`8`, `16` bytes, freed by `agfp_error_free`):**

| Offset | Size | Type | Field | Meaning / Constraints | Endianness/Alignment |
|---:|---:|---|---|---|---|
| `0x00` | `8` | `char*` (`IntPtr`) | `FilterUrl` | Heap-allocated UTF-8 URL string of failing filter | LE, 8-byte aligned |
| `0x08` | `4` | `uint32` | `line` | 1-based line number (`0` for fetch/URL errors) | LE |
| `0x0C` | `4` | `AGFPErrorCode` | `code` | One of `0..7` above | LE |

**`AGFPMetadata` (`Sequential`, Pack=`8`, `48` bytes):**

| Offset | Size | Type | Field | Meaning / Constraints | Endianness/Alignment |
|---:|---:|---|---|---|---|
| `0x00` | `8` | `char*` (`IntPtr`) | `Title` | `! Title:` header string | LE, 8-byte aligned |
| `0x08` | `8` | `char*` (`IntPtr`) | `Description` | `! Description:` header string | LE |
| `0x10` | `8` | `char*` (`IntPtr`) | `Homepage` | `! Homepage:` header string | LE |
| `0x18` | `8` | `char*` (`IntPtr`) | `Version` | `! Version:` header string | LE |
| `0x20` | `8` | `uint64` | `ExpiresInSeconds` | Parsed `! Expires:` TTL in seconds | LE |
| `0x28` | `8` | `uint64` | `LastModifiedSecondsUtc` | Parsed `! Last modified:` Unix timestamp (UTC) | LE |

**Size Limit:** `agfp_push_data_chunk` accumulates `*(uint64*)(state + 0x18) += chunk.len` and requires `< 0x3200001`, capping total filterlist input at **`52,428,800` bytes (`50 MiB`)**.

#### 2.2 Public PF API Enums (`Adguard.Core.AGApi.AGCApi`)

| Enum | Values (`Name = Decimal (Hex)`) |
|---|---|
| `AGPFIsFilteredResult` (`Int32`) | `AGPFIFR_YES = 0 (0x0)`, `AGPFIFR_YES_IMMUTABLE = 1 (0x1)`, `AGPFIFR_NO = 2 (0x2)`, `AGPFIFR_NO_IMMUTABLE = 3 (0x3)`, `AGPFIFR_ERROR = 4 (0x4)` |
| `AGPFRuleResult` (`Int32`) | `AGPFRR_SUCCESS = 0 (0x0)`, `AGPFRR_NOT_ADDED = 1 (0x1)`, `AGPFRR_NOT_FOUND = 2 (0x2)`, `AGPFRR_FAIL = 3 (0x3)`, `AGPFRR_BAD_RULE_TYPE = 4 (0x4)` |
| `AGRuleGenerationOptions` (`Int32` flags) | `RGO_ALL_DOMAINS = 1 (0x1)`, `RGO_IMPORTANT = 2 (0x2)`, `RGO_THIRDPARTY = 4 (0x4)`, `RGO_APPNAME = 8 (0x8)`, `RGO_REMOVEPARAM = 16 (0x10)` |

#### 2.3 `urlfilter` Enums (`Adguard.Core.AGApi.urlfilter`)

**`RequestType` (`Int32` bitmask, `13` members):**

| Value | Hex | Name |
|---:|---|---|
| `0` | `0x000` | `URLFILTER_REQUESTTYPE_ANY` |
| `1` | `0x001` | `URLFILTER_REQUESTTYPE_OTHER` |
| `2` | `0x002` | `URLFILTER_REQUESTTYPE_IMAGE` |
| `4` | `0x004` | `URLFILTER_REQUESTTYPE_SCRIPT` |
| `8` | `0x008` | `URLFILTER_REQUESTTYPE_STYLESHEET` |
| `16` | `0x010` | `URLFILTER_REQUESTTYPE_OBJECT` |
| `32` | `0x020` | `URLFILTER_REQUESTTYPE_XMLHTTPREQUEST` |
| `64` | `0x040` | `URLFILTER_REQUESTTYPE_MEDIA` |
| `128` | `0x080` | `URLFILTER_REQUESTTYPE_FONT` |
| `256` | `0x100` | `URLFILTER_REQUESTTYPE_DOCUMENT` |
| `512` | `0x200` | `URLFILTER_REQUESTTYPE_WEBSOCKET` |
| `1024` | `0x400` | `URLFILTER_REQUESTTYPE_PING` |
| `2048` | `0x800` | `URLFILTER_REQUESTTYPE_SUBDOCUMENT` |

**`RESULT_RULE_TYPE` (`Int32`, `17` slots = `UFRRID_NUMBER = 17` (`0x11`)):**

| Index | Name | Index | Name |
|---:|---|---:|---|
| `0` | `basic` | `9` | `removeheader` |
| `1` | `basic_referrer` | `10` | `hls` |
| `2` | `basic_content` | `11` | `jsonprune` |
| `3` | `replace` | `12` | `permissions` |
| `4` | `csp` | `13` | `referrerpolicy` |
| `5` | `cookie` | `14` | `extension` |
| `6` | `stealth` | `15` | `xmlprune` |
| `7` | `badfilter` | `16` | `urltransform` |
| `8` | `removeparam` | — | `UFRRID_NUMBER = 17` |

**`RuleFlag` (`Int32` bitmask, all `28` bits `0x1..0x8000000`):**

| Bit | Hex | Name | Key Native Mask Membership |
|---:|---|---|---|
| `0` | `0x0000001` | `is_case_sensitive` | — |
| `1` | `0x0000002` | `is_whitelist_rule` | Secondary table (`0x1002` w/ `is_document_rule`) |
| `2` | `0x0000004` | `is_important_rule` | — |
| `3` | `0x0000008` | `is_genericblock_rule` | Secondary table (`0x408`), Doc-only req mask (`0x1086c8`) |
| `4` | `0x0000010` | `is_popup_rule` | Special popup guard (`flags & 0x10`) |
| `5` | `0x0000020` | `is_replace_rule` | **Trusted-only** (`0x08680020`) |
| `6` | `0x0000040` | `is_generichide_rule` | Doc-only req mask (`0x1086c8`) |
| `7` | `0x0000080` | `is_elemhide_rule` | `pf_is_filtered` (`0x8780`), Doc-only req mask (`0x1086c8`) |
| `8` | `0x0000100` | `is_jsinject_rule` | `pf_is_filtered` (`0x8780`), Script/Doc req mask (`0x904`) |
| `9` | `0x0000200` | `is_content_rule` | `pf_is_filtered` (`0x8780`), Doc-only req mask (`0x1086c8`) |
| `10` | `0x0000400` | `is_urlblock_rule` | `pf_is_filtered` (`0x8780`), Secondary table (`0x408`), Doc-only req mask (`0x1086c8`) |
| `11` | `0x0000800` | `is_network_rule` | — |
| `12` | `0x0001000` | `is_document_rule` | Secondary table (`0x1002` w/ `is_whitelist_rule`) |
| `13` | `0x0002000` | `is_csp_rule` | Referrer-domain fallback (`0x10a2000`) |
| `14` | `0x0004000` | `is_badfilter_rule` | Routes to stripped/decomposable `$badfilter` maps |
| `15` | `0x0008000` | `is_extension_rule` | `pf_is_filtered` (`0x8780`), Doc-only req mask (`0x1086c8`) |
| `16` | `0x0010000` | `is_stealth_rule` | Whitelist-only constraint |
| `17` | `0x0020000` | `is_cookie_rule` | Referrer-domain fallback (`0x10a2000`) |
| `18` | `0x0040000` | `is_redirect_rule` | Checked by `urlfilter_applyredirect` |
| `19` | `0x0080000` | `is_removeparam_rule` | **Trusted-only** (`0x08680020`), Referrer-domain fallback (`0x10a2000`) |
| `20` | `0x0100000` | `is_specifichide_rule` | Doc-only req mask (`0x1086c8`) |
| `21` | `0x0200000` | `is_removeheader_rule` | **Trusted-only** (`0x08680020`) |
| `22` | `0x0400000` | `is_hls_rule` | **Trusted-only** (`0x08680020`) |
| `23` | `0x0800000` | `is_jsonprune_rule` | Not in `0x08680020` |
| `24` | `0x1000000` | `is_permissions_rule` | Referrer-domain fallback (`0x10a2000`) |
| `25` | `0x2000000` | `is_referrerpolicy_rule` | — |
| `26` | `0x4000000` | `is_xmlprune_rule` | Not in `0x08680020` |
| `27` | `0x8000000` | `is_urltransform_rule` | **Trusted-only** (`0x08680020`) |

> **Mask Verification:**
> - Trusted-only mask `0x08680020` = `is_replace_rule (0x20) | is_removeparam_rule (0x80000) | is_removeheader_rule (0x200000) | is_hls_rule (0x400000) | is_urltransform_rule (0x8000000)`.
> - `pf_is_filtered` mask `0x8780` = `is_elemhide_rule (0x80) | is_jsinject_rule (0x100) | is_content_rule (0x200) | is_urlblock_rule (0x400) | is_extension_rule (0x8000)`.
> - Doc-only request-type mask `0x1086c8` = `is_genericblock_rule (0x8) | is_generichide_rule (0x40) | is_elemhide_rule (0x80) | is_content_rule (0x200) | is_urlblock_rule (0x400) | is_extension_rule (0x8000) | is_specifichide_rule (0x100000)` (requires `reqType & 0x900`).
> - Referrer-domain fallback mask `0x10a2000` = `is_csp_rule (0x2000) | is_cookie_rule (0x20000) | is_removeparam_rule (0x80000) | is_permissions_rule (0x1000000)`.

**`RuleType` (`Int32`) & `urlfilter_status_t` (`Int32`):**
- `RuleType`: `RULETYPE_INVALID = 0`, `RULETYPE_BASICBLOCKING = 1`, `RULETYPE_BASICEXCEPTIONS = 2`, `RULETYPE_ELEMENTHIDING = 3`, `RULETYPE_CSSINJECTION = 4`, `RULETYPE_SCRIPT = 5`, `RULETYPE_CONTENT = 6`.
- `urlfilter_status_t`: `URLFILTER_FOUND_BLACKLIST = 0`, `URLFILTER_FOUND_WHITELIST = 1`, `URLFILTER_NOTFOUND = 2`, `URLFILTER_ERROR = -1 (0xFFFFFFFF)`.

#### 2.4 Native Result Buffer & Redirect Resource Layouts

**`urlfilter_result_t` (Native `0x110` = `272` bytes; `17` slots × `16` bytes each):**

| Offset | Size | Type | Field | Meaning | Endianness/Alignment |
|---:|---:|---|---|---|---|
| `slot*0x10 + 0x00` | `8` | `urlfilter_multirule_entry_t*` | `entries` | Heap array of matched `{ Status, rule* }` (`16` B each) | LE, 8-byte aligned |
| `slot*0x10 + 0x08` | `4` | `uint32` | `count` | Number of entries in slot | LE |
| `slot*0x10 + 0x0C` | `4` | `uint32` | `reserved` | Padding / unused | LE |

**Redirect Resource Entry (`*(registry + 0x28)` array, stride `0xa8` = `168` bytes) → Output (`0x21` bytes):**

| Input Offset | Output Offset | Size | Type | Field | Meaning |
|---:|---:|---:|---|---|---|
| `entry + 0x80` | `out + 0x20` | `1` | `uint8` | `flags` | Resource metadata/encoding flag (exact bit semantics `UNVERIFIED`) |
| `entry + 0x88` | `out + 0x00` | `16` | `ffstr` | `content_slice_a` | First 16-byte slice (body / content-type order `UNVERIFIED`) |
| `entry + 0x98` | `out + 0x10` | `16` | `ffstr` | `content_slice_b` | Second 16-byte slice |

#### 2.5 Rule Modifier Aliases & Parser Constraints (PE `.rdata` `0x1807a34a0..0x1807a45c8`)

| Canonical Modifier | Accepted Alias(es) | Observed Validation Constraint |
|---|---|---|
| `domain=` | `from=` | Cannot be repeated or mixed (`$domain` + `$from` rejected); non-empty list |
| `denyallow=` | `to=` | Cannot be repeated or mixed; no excluded (`~`) domains; no any-TLD or regex domains; rule pattern must not target a domain |
| `removeparam` | `queryprune` | Trusted-filter-only (`0x08680020`) |
| `replace=` | `replace` | Trusted-filter-only (`0x08680020`) |
| `removeheader` | — | Trusted-filter-only (`0x08680020`) |
| `hls` | — | Trusted-filter-only (`0x08680020`) |
| `urltransform` | — | Trusted-filter-only (`0x08680020`) |
| `method=` | — | Must have a value; **lowercase ASCII only** |
| `csp` | — | Bare `$csp` (without value) must be a whitelist (`@@`) rule |
| `permissions` | — | Bare `$permissions` (without value) must be a whitelist (`@@`) rule |
| `stealth` | — | Whitelist-only (cannot be blocking) |
| `extension` | — | Whitelist-only (cannot be blocking) |
| `generichide` / `~generichide` | `ghide` / `~ghide` | Requires `DOCUMENT`/`SUBDOCUMENT` request type (`0x900`) |
| `specifichide` / `~specifichide` | `shide` / `~shide` | Requires `DOCUMENT`/`SUBDOCUMENT` request type (`0x900`) |
| `elemhide` / `~elemhide` | `ehide` / `~ehide` | Requires `DOCUMENT`/`SUBDOCUMENT` request type (`0x900`) |
| `xmlhttprequest` / `~xmlhttprequest` | `xhr` / `~xhr` | Request type `0x020` |
| `subdocument` / `~subdocument` | `frame` / `~frame` | Request type `0x800` |
| `document` / `~document` | `doc` / `~doc` | Request type `0x100` |
| `stylesheet` / `~stylesheet` | `css` / `~css` | Request type `0x008` |
| `third-party` / `~third-party` | `3p` / `~3p` | Party check |
| `first-party` | `1p` | Party check |
| `strict-third-party` / `strict-first-party` | `strict3p` / `strict1p` | Strict registrable-domain party check |
| `popup` | `popunder` | Special popup guard in `match_rule` |
| `redirect` / `redirect-rule` | — | Must resolve against resource registry (`redirect_resource_lookup`) |
| `match-case` / `~match-case` | — | Case-sensitive pattern flag (`0x1`) |
| `badfilter` / `~badfilter` | — | Stripped via `BADFILTER_STRIP_REGEX` (`\b(badfilter,|,badfilter|badfilter)\b`) |
| `header=`, `jsonprune`, `xmlprune`, `cookie`, `referrerpolicy`, `reason=`, `all`, `network`, `important`, `genericblock`, `jsinject`, `content`, `urlblock`, `image`, `script`, `object`, `media`, `font`, `websocket`, `ping`, `other` | `~` negations on type/flag modifiers | Unknown option → rule ignored; incompatible options / content types logged & rejected |

---

### 3. Control Flow, State Machine & Diagrams

```mermaid
flowchart TD
    A["AGFPDownloadAndCompile (fetch + UTF-8 check + <=50 MiB)"] --> B["agfp_compile_directives (!#if / !#include / meta callbacks)"]
    B --> C["urlfilter_addrule (parse kind==3)"]
    C --> D{"Untrusted & flags & 0x08680020?"}
    D -- Yes --> E["Reject rule (trusted-only modifier)"]
    D -- No --> F["rule_store_insert -> rule_id"]
    F --> G{"flags & 0x4000 ($badfilter)?"}
    G -- Yes --> H{"Decomposable domains?"}
    H -- No --> H1["place_rule_into_stripped_badfilters"]
    H -- Yes --> H2["place_rule_into_decomposable_badfilters"]
    G -- No --> I["Index in primary bucket (domain / 5-char shortcut / leftovers)"]
    I --> J{"(flags & 0x408) or (flags & 0x1002)==0x1002?"}
    J -- Yes --> K["Also index in secondary table (urlfilter+0x08)"]
    J -- No --> L["Ready for Lookup"]
    K --> L

    L --> M["urlfilter_match_raw (lock pf+0x30)"]
    M --> N["Tier 1: search_by_domain (djb2_xor_hash)"]
    N --> O["Tier 2: search_by_shortcuts (5-char lowercase window, quad probe)"]
    O --> P["Tier 3: leftovers linear scan"]
    P --> Q["scan_rule_bucket -> match_rule"]
    Q --> R["Filter: ignored -> shortcut -> 1p/3p -> reqType -> domain -> method -> pattern(0/1/pcre2) -> $badfilter"]
    R --> S["Post-loop deferred eviction of missing/invalid rule IDs"]
    S --> T["urlfilter_merge_results (17 RESULT_RULE_TYPE slots + sort 0/1 + 6 post-passes)"]
```

#### 3.1 Key Algorithms (Language-Agnostic Pseudocode)

```text
function djb2_xor_hash(bytes):
    h = 0x1505  // 5381
    for each byte b in bytes:
        h = unchecked_u32(h * 0x21) xor sign_extend_i32(i8(b))
    return h

function search_by_shortcuts(table, url, ctx):
    if table.size == 0: return
    for pos from 0 to len(url) - 5:
        key = ascii_lowercase(url[pos .. pos+5])   // 5-char sliding window
        h = djb2_xor_hash(key)
        mask = table.capacity - 1
        idx = h & mask
        step = 0
        loop:
            ctrl = (table.ctrl_words[idx >> 4] >> ((idx & 15) * 2)) & 3
            // 2-bit slot state: bit1 (2)=EMPTY, bit0 (1)=TOMBSTONE, 0=OCCUPIED
            if ctrl == 2: break                    // empty -> miss
            if ctrl == 0 and table.hashes[idx] == h:
                bucket = table.values[idx]
                if bucket != null:
                    scan_rule_bucket(bucket, ctx)
                break
            step += 1
            idx = (idx + step) & mask              // quadratic probe (triangular numbers)
            if idx == (h & mask): break

function match_rule(rule, ctx):
    if is_rule_in_ignored_list(rule.text, ctx.ignored): return NO_MATCH
    if rule.has_shortcut and not url_has_shortcut(rule, ctx): return NO_MATCH
    if not check_party(rule, ctx): return NO_MATCH  // 1p / 3p / strict1p / strict3p
    if ctx.reqType != 0:
        if (rule.flags & 0x1086c8) != 0 and (ctx.reqType & 0x900) == 0: return NO_MATCH
        if (rule.flags & 0x100)    != 0 and (ctx.reqType & 0x904) == 0: return NO_MATCH
        if not match_include_exclude_reqtype(rule.opts, ctx.reqType): return NO_MATCH
    if not match_from_domain(rule, ctx): return NO_MATCH
    if not match_to_denyallow(rule, ctx): return NO_MATCH
    if not match_method_lowercase(rule, ctx.method): return NO_MATCH
    if not match_popup_guard(rule, ctx): return NO_MATCH
    if not match_rule_pattern(rule, ctx.url): return NO_MATCH // 0=wild, 1=anchor, 2=pcre2
    if find_matching_badfilter(rule, ctx) != null: return DISABLED_BY_BADFILTER
    return MATCHED

function scan_rule_bucket(bucket, ctx):
    deferred_evict = []
    for entry in bucket:
        rule = rule_store_acquire(entry.rule_id)
        if rule == null:
            deferred_evict.append(entry); continue
        if already_in_results(ctx.results, rule.text):
            rule_store_release(rule); continue
        res = match_rule(rule, ctx)
        if res == -1: deferred_evict.append(entry)
        else if res != 0: append_result(ctx.results, res, rule, entry.filter_id)
        rule_store_release(rule)
    for entry in deferred_evict:
        rule = rule_store_acquire(entry.rule_id)
        if rule != null:
            copy_text = duplicate_cstr(rule.text)
            rule_store_release(rule)
            urlfilter_clearrule(table, copy_text)
```

#### 3.2 Thread Safety, Locking & Lifetime
- **Reader/Matcher Lock:** `pf_match_url_locked` and `pf_is_filtered_locked` acquire a mutex at `pf + 0x30`, enforce a recursion limit counter at `pf + 0x7c` (aborts with error code `6` if it hits `0x7FFFFFFF`, `5` if mutex lock fails), and release the mutex after copying the `0x110`-byte result buffer.
- **Rule Reference Counting:** Every rule lookup during bucket scan calls `rule_store_acquire` and MUST pair with `rule_store_release`.
- **Iterator Safety:** Missing or invalid (`-1`) entries found during `scan_rule_bucket` are buffered in a temporary vector and deleted via `urlfilter_clearrule` only **after** iteration completes.
- **Handle Lifetime:** `pf_open_handle` / `pf_close_handle` manage a `0x10`-byte object using interlocked strong (`+0x08`) and weak (`+0x0C`) reference counts.
- **Error Memory:** Caller of `agfp_download_and_compile` owns returned `AGFPError*` and MUST release it via `agfp_error_free`.

---

### 4. Edge Cases, Workarounds & Failure Modes

| Condition / Failure | Observed Handling / Fallback | Impact if Omitted |
|---|---|---|
| Filterlist exceeds `50 MiB` (`0x3200000` B) | `agfp_push_data_chunk` logs `"Maximum filterlist data size exceeded"` and drops chunk | Unbounded RAM exhaustion on malicious/corrupt filterlists |
| Untrusted filter uses `$replace`, `$removeparam`, `$removeheader`, `$hls`, `$urltransform` | Masked by `0x08680020` in `urlfilter_addrule`; rule rejected and logged | Remote third-party list could arbitrarily rewrite HTML/URLs/headers |
| `$badfilter` rule matches a rule with different `$domain=` ordering | Two-tier lookup: exact stripped-text map first, then domain-decomposable map | Domain-reordered `$badfilter` rules fail to cancel target rules |
| Uppercase HTTP method in `$method=GET` | Parser rejects; `$method` must be lowercase ASCII only | Silent mismatch or false positives depending on case normalization |
| Bare `$csp`, `$permissions`, `$stealth`, `$extension` blocking rules | Parser rejects blocking variant; requires whitelist (`@@`) | Accidental global policy injection / broken sites |
| `$denyallow`/`$to` with `~`, regex, or any-TLD (`*`) | Parser explicitly rejects | Ambiguous exclusion precedence |
| Deleted rule ID still referenced in bucket array | `scan_rule_bucket` queues ID in `deferred_evict` and calls `urlfilter_clearrule` post-loop | Use-after-free or iterator invalidation crash |
| `pf_is_filtered` host has no exact `0x8780` whitelist hit | Falls back to `pf_match_url_locked` and compares matched rule text against `@@\|\|<host>^$document` | False `"filtered"` status for user-allowlisted sites |
| `$redirect` rule references missing/unregistered resource ID | `redirect_resource_lookup` checks `valid` byte, returns `-1`; `urlfilter_applyredirect` logs and returns `has_value=0` | Null dereference or empty broken HTTP redirect |
| Malformed regex in rule pattern | `match_rule_pattern` logs PCRE2 compile/match error, sets error result (`-1`), triggers deferred eviction | Crash or infinite CPU stall on bad filter rule |

---

### 5. Clean-Room Open-Source Design Spec

- **Module Boundaries (Rust / C++ / C#):**
  1. `filter_compiler`: streaming UTF-8 reader capped at `50 MiB`, `!#if`/`!#else`/`!#endif`/`!#include` preprocessor with cycle set, metadata header extractor (`Title`, `Description`, `Homepage`, `Version`, `Expires`, `Last modified`), and typed `CompilerError { url, line, code }`.
  2. `rule_parser`: parses AdGuard/ABP/uBO syntax into `ParsedRule { text, flags: u32, filter_id, req_include, req_exclude, from_domains, to_domains, methods, pattern_kind, pattern, redirect_key, modifiers }`; enforces alias table, whitelist-only modifiers, lowercase `$method`, and trusted-filter mask `0x08680020`.
  3. `rule_index`: `Arc<RuleStore>` (generation-checked IDs) + three lookup tiers (`domain_map`, `shortcut_map` with 5-char lowercase windows & open-addressed hash table, `leftovers` list) + secondary `doc_exception_map` (`0x408` / `0x1002`) + two-tier `badfilter_store` (exact stripped key + domain-decomposable key).
  4. `matcher`: pure read-only snapshot matching (prefer `ArcSwap` / RwLock snapshots over mutation during scan!) returning `MatchResult` partitioned into the 17 `RESULT_RULE_TYPE` slots.
  5. `resource_registry`: immutable map from redirect resource name/alias → `{ content_type, body, is_base64 }` loaded from bundled/curated open-source stubs (e.g., empty JS/CSS/1x1 GIF).
- **Intentional Redesigns:** Use immutable snapshot swaps (`RwLock` or RCU) instead of deferred eviction during read scans; use `HashMap`/SwissTable (`hashbrown`) rather than hand-rolled 2-bit control-word arrays; pre-compile PCRE2/RE2 regexes at rule insertion time rather than lazily during request matching.

---

### 6. Verification Test Vectors & Acceptance Criteria

| # | Input | Expected Output |
|---:|---|---|
| 1 | `agfp_push_data_chunk` pushing `52,428,801` B total | Chunk rejected; error logged (`Maximum filterlist data size exceeded`) |
| 2 | Untrusted filter (`flags=0`) adds `\|\|example.com^$removeparam=utm_source` | Rejected by `0x08680020` trusted-only gate |
| 3 | Trusted filter (`flags=1`) adds `\|\|example.com^$removeparam=utm_source` | Accepted; indexed in `urlfilter` |
| 4 | Rule `\|\|ads.example.com^` + `\|\|ads.example.com^$badfilter` | `match_rule` returns `URLFILTER_NOTFOUND` (disabled by `$badfilter`) |
| 5 | Rule `\|\|a.com^$domain=x.com\|y.com` + `\|\|a.com^$domain=y.com\|x.com,badfilter` | Disabled via decomposable `$badfilter` tier |
| 6 | Request `reqType=IMAGE (0x2)` against rule with `$generichide (0x40)` | Skipped (`0x1086c8` requires `0x900` DOC/SUBDOC) |
| 7 | Request `reqType=SCRIPT (0x4)` against rule with `$jsinject (0x100)` | Allowed to match (`0x904` includes SCRIPT) |
| 8 | Rule with `$method=GET` (uppercase) | Rejected by parser (lowercase only) |
| 9 | Rule with bare `$stealth` or `$extension` (no `@@`) | Rejected by parser (whitelist-only) |
| 10 | Rule with `$from=a.com,domain=b.com` | Rejected by parser (must not repeat/mix) |
| 11 | `agfp_download_and_compile` with circular `!#include` | Returns `AGFPError { code: AGFPE_INCLUDE_CYCLE (2) }` |
| 12 | `pf_is_filtered("https://example.com")` after `pf_change_filtering_state("example.com", disable)` | Matches `@@\|\|example.com^$document`, returns allowlisted state |
| 13 | `djb2_xor_hash("abcde")` | Matches `h=0x1505; h=h*33^'a'; ...; h=h*33^'e'` (`uint32` wrap) |
| 14 | `redirect_resource_lookup` with `valid == 0` | Returns `-1`; `urlfilter_applyredirect` yields `has_value=0` |

**Checklist:**
- [ ] All `28` `RuleFlag` bits and `17` `RESULT_RULE_TYPE` slots match table.
- [ ] Trusted-only mask (`0x08680020`) enforced on all untrusted lists.
- [ ] 5-char lowercase shortcut extraction skips regex rules lacking >=5 literal chars (routes to leftovers).
- [ ] `!#include` cycle detection & `50 MiB` cap verified.

---

### 7. UI / AI Studio Contract

| Key / Control | Type | Default | Valid Range / Enum | Notes / Error States |
|---|---|---|---|---|
| `filter.trusted` | `bool` | `false` (user/custom lists) | `true` / `false` | Enables `$replace`, `$removeparam`, `$removeheader`, `$hls`, `$urltransform` |
| `filter.max_size_bytes` | `uint64` | `52428800` (`50 MiB`) | `1..52428800` | Exceeding surfaces fetch/compile error |
| `compile.error` | object | `null` | `{ filterUrl, line, code: AGFPErrorCode (0..7) }` | Shown in filter editor / update toast |
| `host.filtering_enabled` | `bool` | `true` | `true` / `false` | Maps to `pf_change_filtering_state` (`@@\|\|<host>^$document`) |
| `host.filter_status` | enum | `YES` | `AGPFIsFilteredResult (0..4)` | `*_IMMUTABLE` disables toggle in UI |
| `rule.op_result` | enum | `SUCCESS` | `AGPFRuleResult (0..4)` | `BAD_RULE_TYPE (4)` highlights invalid syntax line |
| `rule.gen_options` | bitmask | `0` | `AGRuleGenerationOptions (1, 2, 4, 8, 16)` | Controls Filtering Log rule wizard checkboxes |

---

### 8. Open Questions, Known Gaps & Hand-Off Notes

- **`UNVERIFIED` — `classify_result_rule_types` (`0x180292fc0`) & `basic_rule_cmp` (`0x180292c00`):** Exact rule-priority sort tie-breaker (`$important` vs `@@` vs `filter_id` ordering) inside `urlfilter_merge_results` (`0x180292c40`) was not decompiled in this batch.
- **`UNVERIFIED` — `merge_post_pass_1..6` (`0x180291d80`, `0x180291cc0`, `0x180292000`, `0x1802925d0`, `0x180291e00`, `0x180292550`):** Exact conflict resolution inside the six post-processing passes of `urlfilter_merge_results` (e.g., `$important` vs `$document`/`$genericblock` cancellation) was not decompiled.
- **`UNVERIFIED` — `bucket_insert_rule` (`0x18025b870`):** Exact rule eligibility criteria deciding `domain_map` vs `5-char shortcut` vs `leftovers` insertion (and shortcut selection heuristic when multiple 5-char windows exist) were not decompiled.
- **`UNVERIFIED` — Redirect resource registry (`entry + 0x80` flag byte & `0x88`/`0x98` slice field order):** Exact mapping of the two 16-byte slices to `body` vs `content-type` and the meaning of the single flag byte at `+0x80` in `redirect_resource_lookup` (`0x18028d660`) require decompiling the registry loader.
- **`UNVERIFIED` — `agfp_compile_directives` (`0x1802266c0`) callees:** Exact `!#if` expression grammar in `AdguardCore.dll` (note Track `6.2` covers the Rust `AdGuardFLM.dll` `boolean_expression_parser.rs` / `conditional_directives_processor.rs`).
- **Out of Scope:** Telemetry reporting of rule hit counts and subscription licensing checks.

---

## Micro-Phase `4.2` — Header, URL Param, CSP, Permissions, Referrer & Cookie Modifiers
- **Status:** `[x] Verified` | **Depth:** `Spec Ready`
- **Targets:**
  - `x64\AdguardCore.dll` — SHA-256: `46326C682C582DB162B452774FC226DABDC0218161A7270B40192A00096FA3AC`
  - `Adguard.Core.dll` — SHA-256: `960158CE18DEE30FA6EDA4621F3B607E7E8644D55DA1493531E6305AD94CCD3F`

### 1. Observed Anchors & Symbol Map

Every native symbol referenced by this micro-phase is mapped below. All remaining sections use semantic names (with raw VAs only once where helpful).

| Ghidra Symbol | Suggested Semantic Name | Binary | Signature / Purpose | Verification Source |
|---|---|---|---|---|
| `FUN_180189000` | `apply_permissions_rules` | `AdguardCore.dll` | Evaluates `RESULT_RULE_TYPE::permissions (0x0c)`, appends `Permissions-Policy` header, sets `MMR_PERMISSIONS_RULE (0x40)` | Decompile |
| `FUN_18018dbc0` | `process_csp` | `AdguardCore.dll` | Walks slot `0x40` (`csp`), validates generated CSP value, appends `Content-Security-Policy`, sets `MMR_CSP_RULE (0x01)` | Decompile |
| `FUN_18026a510` | `urlfilter_applyurltransform` | `AdguardCore.dll` | Checks `is_urltransform_rule (0x8000000)`, iterates compiled regex/decode/encode ops over URL | Decompile |
| `FUN_180269ea0` | `urltransform_next_op` | `AdguardCore.dll` | Iterator yielding transform operations (`kind==1` regex replace, `kind==2` decode/re-encode/transform) | Decompile (caller) |
| `FUN_18025bde0` | `urltransform_apply_regex` | `AdguardCore.dll` | Applies single regex substitution operation to URL string | Decompile (caller) |
| `FUN_18026f390` | `match_param` | `AdguardCore.dll` | Matches query param against whitelist (`kind=1`, `$important` short-circuit) then blacklist (`kind=2`) | Decompile |
| `FUN_18026f830` | `removeparam_extract` | `AdguardCore.dll` | Allocates `0x48`-byte rule; parses leading `~` (invert), `/regex/` or literal text | Decompile |
| `FUN_18026fac0` | `urlfilter_applyremoveparam` | `AdguardCore.dll` | Filters query param slice vector; keeps unmatched or whitelist-matched params; returns remaining + applied rules | Decompile |
| `FUN_180270400` | `match_header` | `AdguardCore.dll` | Matches header against whitelist (`kind=1`, `$important` short-circuit) then blacklist (`kind=2`) | Decompile |
| `FUN_180270630` | `removeheader_extract` | `AdguardCore.dll` | Parses `request:` prefix (`UFMK_REQUEST=0` vs `UFMK_RESPONSE=1`), checks syntax & 41-header denylist, allocates `0x28`-byte rule | Decompile |
| `FUN_180270970` | `urlfilter_applyremoveheader` | `AdguardCore.dll` | Evaluates message headers (`UFMK_REQUEST`/`UFMK_RESPONSE`), collects removed headers & applied rules | Decompile |
| `FUN_1802702f0` | `is_valid_header_name` | `AdguardCore.dll` | Validates HTTP header token syntax (internals `UNVERIFIED`) | Decompile (caller) |
| `FUN_180270120` | `is_allowed_removeheader_name` | `AdguardCore.dll` | Rejects the `41` forbidden header names in `.rdata` `0x1807a59c0..0x1807a5d7f` | Decompile (caller) + PE bytes |
| `FUN_18026b490` | `cookie_rule_extract_modifiers` | `AdguardCore.dll` | Allocates `0x50`-byte parsed cookie rule; parses name or `/regex/`, `;maxAge=<int32>`, `;sameSite=strict\|lax` | Decompile |
| `FUN_18026c7e0` | `match_cookie_name` | `AdguardCore.dll` | Matches cookie name by prefix `memcmp` (`tag=0`) or PCRE2 regex (`tag=1`) | Decompile |
| `FUN_18026cab0` | `match_cookie_rule` | `AdguardCore.dll` | Matches cookie rule list; whitelist pass skips rules specifying `maxAge`/`sameSite`; `$important` short-circuits | Decompile |
| `FUN_18026d1f0` | `need_to_reduce_lifetime` | `AdguardCore.dll` | Compares cookie lifetime against rule `maxAge` using current Windows FILETIME (`100 ns` ticks) | Decompile |
| `FUN_18026cde0` | `modify_lifetime` | `AdguardCore.dll` | Strips `Max-Age` & `Expires`, appends new `Max-Age` and `Expires` (`now + maxAge * 10_000_000`) | Decompile |
| `FUN_18026d760` | `response_apply_cookie_blackrule` | `AdguardCore.dll` | Replaces `SameSite` (`strict`/`lax`) and calls `modify_lifetime` when flagged | Decompile |
| `FUN_18026d880` | `response_try_cookie_blackrules` | `AdguardCore.dll` | Applies blocking `$cookie` rules to `Set-Cookie`; invokes `handle_www_starting_domain` + `Domain` injection | Decompile |
| `FUN_18026e080` | `response_try_cookie_whiterules` | `AdguardCore.dll` | Checks pure whitelist `$cookie` rules (no `maxAge`/`sameSite`) against `Set-Cookie` | Decompile |
| `FUN_18026c6e0` | `handle_www_starting_domain` | `AdguardCore.dll` | Strips `www` prefix and returns `true` when remaining host starts with digits before `.` | Decompile |
| `FUN_18026c4d0` | `append_cookie_domain_attr` | `AdguardCore.dll` | Appends `; Domain=<domain>` if `Domain` attribute is absent (`"%.*s%c%.*s; %s=%.*s"`) | Decompile |
| `FUN_18026e2c0` | `urlfilter_applycookie_request` | `AdguardCore.dll` | Parses `Cookie` header via callback, removes matched cookies, returns rebuilt `; `-joined header & removed names | Decompile |
| `FUN_18026b2d0` | `add_cookie` | `AdguardCore.dll` | Appends cookie slice separated by `"; "` (`0x203b` LE) | Decompile |
| `FUN_18026d460` | `remove_cookie` | `AdguardCore.dll` | Appends null-terminated removed cookie name to tracking buffer | Decompile |
| `FUN_18028d770` | `redirect_rule_parse` | `AdguardCore.dll` | Parses `redirect=` / `redirect-rule=` (13-char prefix check), resolves resource ID in registry | Decompile |
| `FUN_18025d2e0` / `FUN_18025c020` | `extract_csp_value` / `extract_permissions_value` | `AdguardCore.dll` | Extracts modifier value string slice from parsed rule object | Decompile (caller) |
| `FUN_1805bd3e0` | `validate_csp_header` | `AdguardCore.dll` | Parses/validates generated CSP directive string before emitting header | Decompile (caller) |
| `FUN_1805bed50` | `compare_cookie_lifetime` | `AdguardCore.dll` | Returns `0..5` lifetime comparison code against `now_filetime` and `maxAge` | Decompile (caller) |
| `FUN_180114b60` / `FUN_180194180` | `http_headers_append` / `set_modified_meta_reason` | `AdguardCore.dll` | Appends response header `(name, value)` / ORs `AGModifiedMetaReason` bitmask | Decompile (caller) |

> **Note:** Diagnostic response headers observed in `AGFilterHeaders` `.rdata` (`off=0x6d1c38..0x6d1c78`):
> - `X-Adguard-Filtered: {}; version={}`
> - `X-Adguard-Rule: rule={}; filterId={}`

---

### 2. Byte-Level Data Structures, Enums & Wire/IPC Contracts

#### 2.1 `AGModifiedMetaReason` (`Int32` flags, `Adguard.Core.AGApi.AGCApi`)

| Value | Hex | Name | Observed Producer |
|---:|---|---|---|
| `0` | `0x000` | `MMR_NONE` | Initial / unmodified |
| `1` | `0x001` | `MMR_CSP_RULE` | `process_csp` (`0x18018dbc0`) |
| `2` | `0x002` | `MMR_COOKIE_RULE` | `$cookie` modifier pipeline |
| `4` | `0x004` | `MMR_STEALTHMODE` | Track `4.5` (`AGFilterStealthmode`) |
| `8` | `0x008` | `MMR_PARENTAL_CONTROL` | Track `4.5` (`AGFilterParentalControl`) |
| `16` | `0x010` | `MMR_REMOVEHEADER_RULE` | `urlfilter_applyremoveheader` |
| `32` | `0x020` | `MMR_REMOVEPARAM_RULE` | `urlfilter_applyremoveparam` |
| `64` | `0x040` | `MMR_PERMISSIONS_RULE` | `apply_permissions_rules` (`0x180189000`) |
| `128` | `0x080` | `MMR_REFERRERPOLICY_RULE` | `Referrer-Policy` header emitter |
| `256` | `0x100` | `MMR_URLTRANSFORM_RULE` | `urlfilter_applyurltransform` |

#### 2.2 Cookie Event & HTTP Header Structs (`Adguard.Core.dll`)

**`AGCookieModifierSource` (`Int32`):** `CMS_RULE = 0 (0x0)`, `CMS_STEALTHMODE = 1 (0x1)`.

**`AGCookieModifiedEvent` (`ValueType`, `Adguard.Core.AGApi.AGCApi`):**

| Field | Type | Meaning |
|---|---|---|
| `SessionId` | `UInt64` | Proxy session identifier |
| `RequestId` | `UInt64` | HTTP request identifier |
| `Source` | `AGCookieModifierSource` | `0` = filter `$cookie` rule, `1` = Stealth Mode |
| `pRules` | `IntPtr` | Matched rule list pointer |
| `pOriginal` | `IntPtr` | Original `Cookie` / `Set-Cookie` header |
| `pModified` | `IntPtr` | Rewritten header (or removed/empty) |

**`http_header+HttpVersion` (`Int32`):** `HTTP_VER_0_9 = 9 (0x9)`, `HTTP_VER_1_0 = 256 (0x100)`, `HTTP_VER_1_1 = 257 (0x101)`, `HTTP_VER_2_0 = 512 (0x200)`.

#### 2.3 Native Parsed Modifier Struct Layouts

**Parsed `$cookie` Rule (`0x50` = `80` bytes, `cookie_rule_extract_modifiers`):**

| Offset | Size | Type | Field | Meaning / Constraints | Endianness/Alignment |
|---:|---:|---|---|---|---|
| `0x00` | `56` | union | `name_matcher` | `std::string` (`tag=0`) or compiled PCRE2 regex (`tag=1`) | LE |
| `0x38` | `1` | `uint8` | `matcher_tag` | `0` = literal prefix `memcmp`, `1` = PCRE2 regex | LE |
| `0x40` | `8` | `int64` | `max_age` | Parsed signed 32-bit int seconds (sign-extended); overflow=`0x22`, invalid=`0x16` | LE |
| `0x48` | `4` | `int32` | `same_site` | `0` = unset, `1` = `strict`, `2` = `lax` (ASCII case-insensitive) | LE |
| `0x4C` | `1` | `uint8` | `has_max_age` | `1` if `maxAge=<n>` specified; disables whitelist eligibility | LE |

**Parsed `$removeheader` Rule (`0x28` = `40` bytes, `removeheader_extract`):**

| Offset | Size | Type | Field | Meaning / Constraints | Endianness/Alignment |
|---:|---:|---|---|---|---|
| `0x00` | `4` | `int32` | `message_kind` | `0` = `UFMK_REQUEST` (literal `"request:"` prefix), `1` = `UFMK_RESPONSE` | LE |
| `0x08` | `32` | `std::string` | `header_name` | Validated header name NOT in 41-header denylist | LE |

**Parsed `$removeparam` Rule (`0x48` = `72` bytes, `removeparam_extract`):**

| Offset | Size | Type | Field | Meaning / Constraints | Endianness/Alignment |
|---:|---:|---|---|---|---|
| `0x00` | `1` | `uint8` | `invert` | `1` if leading `~` negation present | LE |
| `0x08` | `56` | union | `param_matcher` | Literal exact text or compiled `/regex/` matcher | LE |
| `0x40` | `1` | `uint8` | `matcher_tag` | Text vs regex discriminator (`0`/`1` or `-1` empty) | LE |

#### 2.4 Complete `$removeheader` Forbidden Header Denylist (`41` Headers, `.rdata` `0x1807a59c0..0x1807a5d7f`)

| # | Header Name | # | Header Name | # | Header Name |
|---:|---|---:|---|---:|---|
| `1` | `access-control-allow-origin` | `15` | `feature-policy` | `29` | `sec-websocket-accept` |
| `2` | `access-control-allow-credentials` | `16` | `origin-isolation` | `30` | `sec-websocket-protocol` |
| `3` | `access-control-allow-headers` | `17` | `strict-transport-security` | `31` | `sec-websocket-version` |
| `4` | `access-control-allow-methods` | `18` | `upgrade-insecure-requests` | `32` | `p3p` |
| `5` | `access-control-expose-headers` | `19` | `x-content-type-options` | `33` | `sec-fetch-mode` |
| `6` | `access-control-max-age` | `20` | `x-download-options` | `34` | `sec-fetch-dest` |
| `7` | `timing-allow-origin` | `21` | `x-frame-options` | `35` | `sec-fetch-site` |
| `8` | `allow` | `22` | `x-permitted-cross-domain-policies` | `36` | `sec-fetch-user` |
| `9` | `cross-origin-embedder-policy` | `23` | `x-powered-by` | `37` | `referrer-policy` |
| `10` | `cross-origin-opener-policy` | `24` | `x-xss-protection` | `38` | `content-length` |
| `11` | `cross-origin-resource-policy` | `25` | `public-key-pins` | `39` | `accept` |
| `12` | `content-security-policy` | `26` | `public-key-pins-report-only` | `40` | `accept-encoding` |
| `13` | `content-security-policy-report-only` | `27` | `sec-websocket-key` | `41` | `host` |
| `14` | `expect-ct` | `28` | `sec-websocket-extensions` | — | Total verified: **`41`** |

#### 2.5 `compare_cookie_lifetime` Return Codes (`need_to_reduce_lifetime` `0x18026d1f0`)

| Code | Observed Handling | Action |
|---:|---|---|
| `0` | Logs `"some internal error happened during cookie lifetime parsing"` | No modify |
| `1` | Logs `"lifetime attributes have malformed syntax -- do not modify it"` | No modify |
| `2` | Reduces lifetime | Call `modify_lifetime` |
| `3` / `4` | Logs `"cookie has a lifetime shorter than rule's one -- do not modify it"` | No modify |
| `5` | Reduces lifetime | Call `modify_lifetime` |

---

### 3. Control Flow, State Machine & Diagrams

```mermaid
flowchart TD
    REQ["HTTP Request Arrives"] --> UT["urlfilter_applyurltransform (MMR_URLTRANSFORM_RULE 0x100)"]
    UT --> RP["urlfilter_applyremoveparam (MMR_REMOVEPARAM_RULE 0x20)"]
    RP --> RHQ["urlfilter_applyremoveheader UFMK_REQUEST (MMR_REMOVEHEADER_RULE 0x10)"]
    RHQ --> CKQ["urlfilter_applycookie_request (MMR_COOKIE_RULE 0x02)"]
    CKQ --> UP["Upstream Server"]

    UP --> RES["HTTP Response Headers"]
    RES --> RHR["urlfilter_applyremoveheader UFMK_RESPONSE (0x10)"]
    RHR --> CSP["process_csp -> Content-Security-Policy (MMR_CSP_RULE 0x01)"]
    CSP --> PERM["apply_permissions_rules -> Permissions-Policy (MMR_PERMISSIONS_RULE 0x40)"]
    PERM --> REFP["Referrer-Policy (MMR_REFERRERPOLICY_RULE 0x80)"]
    REFP --> CKW{"response_try_cookie_whiterules (pure @@$cookie only)"}
    CKW -- Exempt --> OUT["Modified Headers + X-Adguard-Filtered / X-Adguard-Rule"]
    CKW -- Not Exempt --> CKB["response_try_cookie_blackrules -> sameSite / maxAge+Expires / www Domain"]
    CKB --> OUT
```

#### 3.1 Key Algorithms (Language-Agnostic Pseudocode)

```text
function eval_whitelist_then_blacklist(wl_rules, bl_rules, item):
    wl = match_first(wl_rules, item)
    if wl != null and (wl.flags & IS_IMPORTANT):
        return wl          // $important whitelist short-circuits blacklist
    bl = match_first(bl_rules, item)
    if bl != null: return bl
    return wl              // non-important whitelist if no blacklist matched

function modify_cookie_lifetime(set_cookie, max_age_sec):
    strip_attr(set_cookie, "Max-Age")
    strip_attr(set_cookie, "Expires")
    append_attr(set_cookie, "Max-Age", to_decimal(max_age_sec))
    if max_age_sec == 0:
        expires_ft = 0     // epoch
    else:
        expires_ft = now_windows_filetime_100ns() + max_age_sec * 10_000_000
    append_attr(set_cookie, "Expires", format_http_date(expires_ft))

function parse_removeheader(param, is_whitelist):
    if param is empty:
        return OK_EMPTY if is_whitelist else ERROR("Blocking rule must have header")
    if param[0] != '=': return ERROR("Expected '='")
    body = param[1..]
    if body starts with "request:":
        kind = UFMK_REQUEST (0); name = body[8..]
    else:
        kind = UFMK_RESPONSE (1); name = body
    if not is_valid_header_name(name): return ERROR("Invalid header name")
    if name.lower() in FORBIDDEN_41_HEADERS: return ERROR("Forbidden header name")
    return RemoveHeaderRule { kind, name }
```

#### 3.2 Thread Safety, Locking & Lifetime
- Header/param/cookie evaluators operate on per-request immutable rule slices returned by `urlfilter_match` and mutable per-request header/buffer objects — no shared mutable state inside modifier evaluators.
- `urlfilter_applycookie_request` allocates temporary header rebuild and removed-cookie string buffers freed before returning ownership to caller.
- `modify_lifetime` reads system clock (`GetSystemTimeAsFileTime` equivalent in `100 ns` ticks) without locking.
- `AGCookieModifiedEvent` strings (`pRules`, `pOriginal`, `pModified`) are valid only for the duration of the synchronous `cbd_onCookieModified` callback.

---

### 4. Edge Cases, Workarounds & Failure Modes

| Condition / Failure | Observed Handling / Fallback | Impact if Omitted |
|---|---|---|
| Blocking `$removeheader` with empty parameter | Rejected with `"Blocking rule must have some header in parameters"` | Undefined header deletion |
| `$removeheader` targeting CORS/CSP/HSTS/WebSocket/Host/etc. (`41` headers) | Rejected via `is_allowed_removeheader_name` | Site breakage, CORS/security policy stripping, broken framing |
| `$csp` rule produces syntactically invalid CSP header | `validate_csp_header` fails; rule skipped, `MMR_CSP_RULE` NOT set | Browser ignores/breaks entire CSP policy |
| `$cookie` whitelist rule specifies `maxAge` or `sameSite` | Skipped during request/response whitelist pass (`match_cookie_rule`, `response_try_cookie_whiterules`) | Modifying rule accidentally acts as blanket allowlist |
| `$cookie` `maxAge` overflows signed 32-bit int or is non-numeric | Rejected by parser (`errno` `0x22` / `0x16`) | Negative/wrapped expiry deleting cookies immediately |
| `$cookie` `sameSite` value other than `strict` or `lax` (e.g., `none`) | Rejected (`"wrong sameSite value"`) | Invalid `SameSite` attribute emitted |
| `$cookie` existing lifetime already shorter than rule `maxAge` | `compare_cookie_lifetime` returns `3`/`4` → untouched | Extends tracking cookie lifetime instead of clamping! |
| `$cookie` on `www.<digits>.*` host without `Domain=` attribute | `handle_www_starting_domain` triggers `; Domain=<domain>` append | Subdomain/apex cookie scoping mismatch |
| `$cookie` trailing `;` or regex missing `/.../` delimiters | Parser rejects rule | Empty attribute or misparsed literal cookie name |
| `$removeparam` bare `=` or bare `~` | Rejected (`"there must be some expression specified after equal sign"`) | Strips every query parameter on matching URL |

---

### 5. Clean-Room Open-Source Design Spec

- **Module Boundaries:**
  1. `url_transform`: sequential pipeline applying regex substitutions and percent-decode/re-encode transforms (`MMR_URLTRANSFORM_RULE = 0x100`).
  2. `query_param_filter`: parses `[~](literal | /regex/flags)` rules; evaluates `whitelist (important)` > `blacklist` > `whitelist` per query parameter.
  3. `header_filter`: validates `request:` prefix (`UFMK_REQUEST`/`UFMK_RESPONSE`), rejects all `41` forbidden headers (case-insensitive), appends validated `Content-Security-Policy`, `Permissions-Policy`, and `Referrer-Policy` headers, and sets `AGModifiedMetaReason` flags.
  4. `cookie_filter`: separates request `Cookie` deletion (pure name/regex rules; `; `-joined rebuild) from response `Set-Cookie` rewriting (pure-whitelist exemption → `SameSite` replacement → `Max-Age`+`Expires` monotonic clamping never extending shorter lifetimes → optional `Domain` append).
- **Intentional Redesigns:** Use `i64` Unix timestamps (`chrono`/`time`) instead of Windows `100 ns` FILETIME ticks; support `SameSite=None; Secure` only as an explicit opt-in extension (disabled by default for parity).

---

### 6. Verification Test Vectors & Acceptance Criteria

| # | Input | Expected Output |
|---:|---|---|
| 1 | `$removeheader=content-security-policy` | Rejected (`Forbidden header name`) |
| 2 | `$removeheader=request:x-tracking-id` | Accepted as `UFMK_REQUEST (0)`, strips request header `x-tracking-id` |
| 3 | `$removeheader=x-powered-by` | Rejected (in 41-header denylist) |
| 4 | `$removeheader=x-custom-ad-id` | Accepted as `UFMK_RESPONSE (1)`, strips response header |
| 5 | `@@\|\|example.com^$removeheader` (empty param, whitelist) | Accepted (clears/exempts removeheader rules) |
| 6 | `$removeheader` (empty param, blocking) | Rejected |
| 7 | `$removeparam=` or `$removeparam=~` | Rejected (empty expression) |
| 8 | Request `?utm_source=x&id=42` w/ `$removeparam=utm_source` | Remaining `?id=42`; `MMR_REMOVEPARAM_RULE (0x20)` set |
| 9 | `$cookie=sid;maxAge=60;sameSite=Lax` on `Set-Cookie: sid=1; Max-Age=3600` | Rewritten with `Max-Age=60`, `Expires=<now+60s>`, `SameSite=lax` |
| 10 | `$cookie=sid;maxAge=3600` on `Set-Cookie: sid=1; Max-Age=60` | Unchanged (existing lifetime shorter: code `3`/`4`) |
| 11 | `$cookie=sid;sameSite=none` | Rejected (`wrong sameSite value`) |
| 12 | `@@\|\|example.com^$cookie=sid;maxAge=60` | Skipped as whitelist (has modifying attributes) |
| 13 | `$csp=invalid;;;directive` | Skipped; `MMR_CSP_RULE (0x01)` NOT set |
| 14 | `$permissions=camera=()` | Appends `Permissions-Policy: camera=()`; sets `MMR_PERMISSIONS_RULE (0x40)` |

**Checklist:**
- [ ] All `41` forbidden `$removeheader` names enforced case-insensitively.
- [ ] Cookie lifetime clamp never increases an already-shorter `Max-Age`/`Expires`.
- [ ] Pure whitelist vs modifying `$cookie` rule separation enforced.
- [ ] `AGModifiedMetaReason` bitmask matches `0x1..0x100`.

---

### 7. UI / AI Studio Contract

| Key / Control | Type | Default | Valid Range / Enum | Notes / Error States |
|---|---|---|---|---|
| `log.modified_meta_reason` | bitmask | `0` | `AGModifiedMetaReason (0..0x100)` | Renders badges in Filtering Log (`CSP`, `Cookie`, `RemoveParam`, etc.) |
| `cookie.modifier_source` | enum | `CMS_RULE` | `CMS_RULE (0)`, `CMS_STEALTHMODE (1)` | Distinguishes filter rule vs Stealth Mode cookie edits |
| `http.header_debug` | `bool` | `false` | `true` / `false` | Emits `X-Adguard-Filtered` / `X-Adguard-Rule` diagnostics |
| `http.version` | enum | `HTTP_VER_1_1` | `9, 256, 257, 512` | Matches `HttpVersion` enum |

---

### 8. Open Questions, Known Gaps & Hand-Off Notes

- **`UNVERIFIED` — `Referrer-Policy` emitter function:** String `"Referrer-Policy"` confirmed in `.rdata` (`off=0x5e6ef8`) adjacent to `processHttpRequest`, and `MMR_REFERRERPOLICY_RULE = 0x80` confirmed in `Adguard.Core.dll`, but the native emitter function body was not decompiled in this batch (exact directive merge/override policy when multiple `$referrerpolicy` rules match is `UNVERIFIED`).
- **`UNVERIFIED` — Exact `compare_cookie_lifetime` (`0x1805bed50`) distinction between return codes `2` vs `5` and `3` vs `4`:** Callers treat `{2,5}` identically (reduce) and `{3,4}` identically (keep shorter lifetime), while internal parser states distinguishing them (e.g., `Max-Age` vs `Expires` vs session cookie) were not decompiled.
- **`UNVERIFIED` — `urltransform_next_op` (`0x180269ea0`) grammar & `b64` token (`0x1807a4abc`):** Exact syntax of `$urltransform` sub-directives (`b64`, decode/encode ops) was not decompiled in full.
- **`UNVERIFIED` — Exact `match_param` / `match_header` helper ordering (`0x18026f560`, `0x180270330`):** Whitelist-`$important` short-circuit over blacklist is verified, but tie-breaking among multiple matching blacklist rules was not decompiled.
- **Out of Scope:** Stealth Mode automatic cookie TTL clamping (`CMS_STEALTHMODE`) is deferred to Micro-Phase `4.5`.

---

## Micro-Phase `4.3` — Streaming HTML Parser (`$$` Rules) & Cosmetic CSS / ExtendedCSS Injection
- **Status:** `[x] Verified` | **Depth:** `Spec Ready`
- **Targets:**
  - `x64\AdguardCore.dll` — SHA-256: `46326C682C582DB162B452774FC226DABDC0218161A7270B40192A00096FA3AC`
  - `Adguard.Core.dll` — SHA-256: `960158CE18DEE30FA6EDA4621F3B607E7E8644D55DA1493531E6305AD94CCD3F`

### 1. Observed Anchors & Symbol Map

Every native symbol referenced by this micro-phase is mapped below. All remaining sections use semantic names (with raw VAs only once where helpful).

| Ghidra Symbol | Suggested Semantic Name | Binary | Signature / Purpose | Verification Source |
|---|---|---|---|---|
| `FUN_180088a40` | `init_collapsible_tag_set` | `AdguardCore.dll` | Initializes static `10`-tag lookup set (`img`, `iframe`, `fencedframe`, `object`, `embed`, `script`, `link`, `portal`, `video`, `source`) | Decompile + PE bytes |
| `FUN_1801c1910` | `get_content_script_values` | `AdguardCore.dll` | Parses `dmn`, `app`, `css`, `js`, `rel`, `rji` query params; generates stealth JS, domain JS/scriptlets, CSS/ExtendedCSS, and `filteringContext` JSON | Decompile + PE bytes |
| `FUN_1801c2d00` | `format_html_timing_comments` | `AdguardCore.dll` | Emits `<!-- Overall parsing time: {} us -->` and per-stage `<!-- {} timer: {} us -->` comments | Decompile |
| `FUN_1801c4270` | `check_content_filter_rules` | `AdguardCore.dll` | Locks `htmlfilter+0x78`, evaluates matched `htmlrule_s` list, emits `AGHtmlElementRemovedEvent` on removal, updates stage timing | Decompile |
| `FUN_1801c4820` | `process_meta_content_language` | `AdguardCore.dll` | Extracts `<meta http-equiv="Content-Language" content="...">` and records document language | Decompile |
| `FUN_1801c4f70` | `process_meta_csp` | `AdguardCore.dll` | Extracts `<meta http-equiv="Content-Security-Policy">`, permits AdGuard local host, emits `<meta {}="{}" content="{}"/>` | Decompile + PE bytes |
| `FUN_1801c62f0` | `extract_element_resource_url` | `AdguardCore.dll` | Extracts `src`/`data-rocketsrc`/`data-src` (`8` tags), `href` (`a`, `link`), or calls `extract_object_url` (`object`) | Decompile + PE bytes |
| `FUN_1801c71e0` | `extract_object_url` | `AdguardCore.dll` | Specialized resource URL extractor for `<object>` tags (internals `UNVERIFIED`) | Decompile (caller) |
| `FUN_1801c77b0` | `dispatch_parser_by_content_type` | `AdguardCore.dll` | Routes `text/xml` & `application/xml` to XML parser; `text/html` to HTML parser (`is_html=1`); else `is_html=0` | Decompile |
| `FUN_1801c2ac0` / `FUN_1801c5bf0` | `ag_filter_html_ctor` / `html_filter_ctor` | `AdguardCore.dll` | Constructs `AGFilterHtml` and `HtmlFilter` (`0x128` B) instances | Decompile |
| `FUN_1802d4df0` | `compile_wildcard_attr` | `AdguardCore.dll` | Converts deprecated `wildcard="..."` value to PCRE2 regex (`flags=0x1223`) | Decompile |
| `FUN_1802d50a0` | `do_attributes_match` | `AdguardCore.dll` | Case-insensitive tag match + open-addressed attribute map check (presence, empty-exact, or substring) | Decompile |
| `FUN_1802d54c0` | `extract_html_attributes` | `AdguardCore.dll` | Parses `[attr="val"]`, `[attr]`, `tag-content`, `wildcard`, `min-length`, `max-length`, and `:contains`/`:has-text`/`:abp-contains` | Decompile |
| `FUN_1802d6a80` | `extract_rule_mask_and_filter` | `AdguardCore.dll` | Checks `$$` (blocking, `2` B) or `$@$` (exception, `3` B) marker | Decompile + PE bytes |
| `FUN_1802d6ca0` | `insert_attribute_in_map` | `AdguardCore.dll` | Inserts `[name]=val` into selector's open-addressed map; rejects duplicates | Decompile |
| `FUN_1802d7df0` | `htmlfilter_addrule` | `AdguardCore.dll` | Allocates `0x80`-byte `htmlrule_s`, parses modifiers/mask/selector chain (`0x18`-byte parent-linked nodes) | Decompile |
| `FUN_1802d8590` | `htmlfilter_alloc` | `AdguardCore.dll` | Allocates `0x40`-byte `htmlfilter_s` container and rules storage | Decompile |
| `FUN_1802d87a0` | `htmlfilter_match_element` | `AdguardCore.dll` | Evaluates compiled `htmlrule_s` against streaming parsed HTML element (internals `UNVERIFIED`) | Decompile (caller) |
| `FUN_1802da940` | `on_end_tag_not_found` | `AdguardCore.dll` | Malformed-HTML recovery: closes unclosed parent using last child's end offset when children exist | Decompile |
| `FUN_1802db940` | `process_end_tag` | `AdguardCore.dll` | Fast-path top-of-stack close; otherwise scans open stack; drops unmatched stray end tags | Decompile |
| `FUN_1802d2570` | `generate_css_and_extcss` | `AdguardCore.dll` | Generates `(commonCss, specificCss, extendedCssRules)` payloads for document (internals `UNVERIFIED`) | Decompile (caller) |
| `FUN_18023e4b0` | `generate_js_and_scriptlets` | `AdguardCore.dll` | Generates domain-based JS / scriptlets payload (internals `UNVERIFIED`) | Decompile (caller) |
| `FUN_1801af6b0` | `update_meta_csp_for_injection` | `AdguardCore.dll` | Appends AdGuard local host allowances to parsed `<meta>` CSP policy (internals `UNVERIFIED`) | Decompile (caller) |
| `FUN_1801d38d0` | `generate_stealth_script` | `AdguardCore.dll` | Generates Stealth Mode JS injection when enabled (covered in `4.5`) | Decompile (caller) |
| `FUN_180192f50` | `emit_html_element_removed_event` | `AdguardCore.dll` | Fires `cbd_onHtmlElementRemoved` event with rule, element, and `RequestType` | Decompile (caller) |

> **Bundled JS Versions Observed in `.rdata`:**
> - `content-script - v3.3.2 - 12/1/2026` (`0x1805ead80`)
> - `@adguard/extended-css v2.0.52` (`0x1805eadaa`)
> - `content-script for Internet Explorer - v3.3.2 - 12/1/2026` (`0x1805fb273`, excludes extended-css & scriptlets)
> - Embedded Rust `cssparser` crate strings observed adjacent to `html_parser.cpp` (`0x1807da8f8..0x1807dabc8`).

---

### 2. Byte-Level Data Structures, Enums & Wire/IPC Contracts

#### 2.1 `AGModifiedContentReason` (`Int32` flags, `Adguard.Core.AGApi.AGCApi`)

| Value | Hex | Name | Owner Phase |
|---:|---|---|---|
| `0` | `0x00` | `MCR_NONE` | — |
| `1` | `0x01` | `MCR_REPLACE_RULE` | `4.4` |
| `2` | `0x02` | `MCR_HTML_ELEM_REMOVED` | **`4.3`** |
| `4` | `0x04` | `MCR_COSMETIC_RULE` | **`4.3`** |
| `8` | `0x08` | `MCR_HLS_RULE` | `4.4` |
| `16` | `0x10` | `MCR_JSONPRUNE_RULE` | `4.4` |
| `32` | `0x20` | `MCR_XMLPRUNE_RULE` | `4.4` |
| `64` | `0x40` | `MCR_SERVICE_WORKER_INJECT` | `4.4` |

#### 2.2 `AGHtmlElementRemovedEvent` (`ValueType`, `Adguard.Core.AGApi.AGCApi`)

| Field | Type | Meaning |
|---|---|---|
| `SessionId` | `UInt64` | Proxy session identifier |
| `RequestId` | `UInt64` | HTTP request identifier |
| `pRules` | `IntPtr` | Matched `$$` content rule list |
| `BlockedUrl` | `IntPtr` | Blocked subresource URL (if collapse rule) |
| `HtmlElementName` | `IntPtr` | Element tag name |
| `HtmlElement` | `IntPtr` | Raw serialized HTML element text |
| `ResourceType` | `RequestType` | Derived element resource type (`urlfilter+RequestType`) |

#### 2.3 Native `htmlrule_s` (`0x80` = `128` B) & Selector Node (`0x18` = `24` B)

| Offset | Size | Type | Field | Meaning / Constraints | Endianness/Alignment |
|---:|---:|---|---|---|---|
| `0x00` | `32` | struct | `base_header` | Rule flags (`bit 0` = whitelist/exception) & linkage | LE |
| `0x20` | `8` | `char*` | `rule_text` | Heap copy of raw rule string | LE |
| `0x38` | `4` | `int32` | `filter_id` | Source filterlist ID | LE |
| `0x40` | `8` | `char*` | `selector_body` | Selector portion after `$$` / `$@$` marker | LE |
| `0x48` | `8` | `char*` | `tag_content` | Literal substring from `tag-content` or non-regex `:contains` | LE |
| `0x50` | `8` | `int64` | `max_length` | Non-negative decimal (`0` = unset) | LE |
| `0x58` | `8` | `int64` | `min_length` | Non-negative decimal; rejected if `min_length > max_length` | LE |
| `0x60` | `16` | union | `content_regex` | Compiled PCRE2 regex (`wildcard` `0x1223`, or `:contains(/.../)` `flags \| 0x1203`) | LE |
| `0x70` | `1` | `uint8` | `has_content_regex` | `1` if `content_regex` compiled | LE |
| `0x78` | `8` | `selector_node*` | `selector_head` | Head of `0x18`-byte parent-linked selector chain (`node+0x10` = parent) | LE |

**Selector Node (`0x18` B):** `+0x00` `char* tag_name` (`null`/empty = wildcard `*`), `+0x08` `attr_map*` (open-addressed map with 2-bit control words), `+0x10` `selector_node* parent`.

**Supported `$$` Pseudo-Classes (all `3` verified):** `:contains(...)` (8 B), `:has-text(...)` (8 B), `:abp-contains(...)` (13 B). All three are **forbidden** on parent selectors (`is_target == 0`).

**Rule Markers:** `$$` (blocking, `2` B), `$@$` (exception, `3` B).

#### 2.4 Content-Script Injection Contract & Query Parameters

**Head `<script>` Tag Template (`0x1806d2110`):**
```html
<script type="text/javascript" nonce="{nonce}" src="//{host}?ts={ts}&amp;dmn={dmn}&amp;app={app}&amp;css={css}&amp;js={js}&amp;rel={rel}&amp;rji={rji}..."></script>
```
> Note: exact format string has `10` key/value pairs (`ts` + `4` string pairs + `5` decimal `:d` pairs + optional trailing fragment); `6` parameter names verified at `0x1806d17e8..0x1806d17fc` (`dmn`, `app`, `css`, `js`, `rel`, `rji`). Remaining `3` integer param keys are `UNVERIFIED`.

**Content-Script JS Envelope (`0x1805eadd7`, `9` keys):**

```js
var e = {
  commonCss: $_commonCss_,
  specificCss: $_specificCss_,
  extendedCssRules: $_extendedCssRules_,
  script: $_script_,
  nonce: $_nonce_,
  filteringContext: $_filteringContext_,   // {"isReferrerRuleJsInject":bool,"isReferrerRuleElemhide":bool}
  interceptionContext: $_interceptionContext_,
  safeBrowsingUrl: $_safeBrowsingUrl_,
  verbose: $_verbose_                      // AGCApiGetDeveloperModeFlags() >> 3 & 1
};
```

**Collapsible Element Tag Tables (`init_collapsible_tag_set` & `extract_element_resource_url`):**

| Group | Count | Exact Tags | Inspected Attribute Order |
|---|---:|---|---|
| Standard media/frame tags | `8` | `img`, `iframe`, `fencedframe`, `embed`, `script`, `portal`, `video`, `source` | `src` → `data-rocketsrc` → `data-src` |
| Object tag | `1` | `object` | Specialized `extract_object_url` (`0x1801c71e0`) |
| Link tags | `2` | `a`, `link` | `href` |
| Global URL-match tag set | `10` | `img`, `iframe`, `fencedframe`, `object`, `embed`, `script`, `link`, `portal`, `video`, `source` | Dispatches collapse check |

**Debug Timing Comments (`format_html_timing_comments`):**
- `<!-- Overall parsing time: {} us -->`
- `<!-- {} timer: {} us -->` for `Collapse rules`, `Match url in collapse rules`, `Content rules`, `Css rules`.

---

### 3. Control Flow, State Machine & Diagrams

```mermaid
flowchart TD
    CT["dispatch_parser_by_content_type"] --> XML{"text/xml or application/xml?"}
    XML -- Yes --> XP["XML Parser"]
    XML -- No --> HP["Streaming HTML Parser (is_html=1 if text/html else 0)"]

    HP --> TAG{"Start / End Tag Event"}
    TAG --> META["meta http-equiv: Content-Language / Content-Security-Policy"]
    META --> CSPRE["Rewrite <meta http-equiv='Content-Security-Policy'> to allow local host"]
    TAG --> COLL{"Tag in 10-tag collapse set or 'a'?"}
    COLL -- Yes --> URL["extract_element_resource_url (src/data-rocketsrc/data-src/href)"]
    URL --> COLLM["Collapse URL rule match -> hide/remove element"]
    TAG --> CONT["check_content_filter_rules (lock + htmlrule_s $$ rules)"]
    CONT --> ATTR["do_attributes_match + length + :contains / PCRE2"]
    ATTR -- Match --> REM["Remove element span + AGHtmlElementRemovedEvent (MCR_HTML_ELEM_REMOVED=2)"]
    TAG --> UNCL["on_end_tag_not_found -> close at last child end offset"]
    TAG --> END["process_end_tag -> top-of-stack fast path, else scan & drop stray"]

    HP --> HEAD["buildHtmlHeadContent -> inject <script nonce='...' src='//host?ts=...'>"]
    HEAD --> REQ["Browser fetches local content-script"]
    REQ --> GEN["get_content_script_values -> Stealth JS + Scriptlets + commonCss + specificCss + ExtendedCSS"]
    GEN --> RESP["Serve content-script v3.3.2 + @adguard/extended-css v2.0.52 (MCR_COSMETIC_RULE=4)"]
```

#### 3.1 Key Algorithms (Language-Agnostic Pseudocode)

```text
function on_end_tag_not_found(elem):
    if elem.child_count > 0:
        last_child = elem.children[elem.child_count - 1]
        close_pos = last_child.end_pos if last_child.end_pos != 0 else last_child.start_tag_end
        elem.end_pos = close_pos
        elem.end_tag_start = close_pos + 1
        elem.is_synthetic_close = true
    fire_on_end_element(elem)

function process_end_tag(end_tag, open_stack):
    if open_stack.is_empty(): return
    if open_stack.top().tag_name == end_tag.name:
        pop_and_close(open_stack, end_tag); return
    match_idx = find_from_top(open_stack, end_tag.name)
    if match_idx == NOT_FOUND:
        log_debug("Start tag not found"); return    // drop stray closing tag
    close_unclosed_above(open_stack, match_idx)
    pop_and_close(open_stack, end_tag)

function match_attributes(selector, elem):
    if selector.tag_name != null and selector.tag_name != "":
        if not eq_ascii_icase(selector.tag_name, elem.tag_name): return false
    if selector.attrs is empty: return true
    if elem.attrs is empty: return false
    for (req_key, req_val) in selector.attrs:
        elem_val = find_attr_icase(elem.attrs, req_key)
        if elem_val == MISSING: return false
        if req_val == null: continue                // presence-only [attr]
        if elem_val == null: return false
        if req_val == "":
            if elem_val != "": return false         // exact empty match
        else if not contains_substr(elem_val, req_val):
            return false                            // substring match
    return true
```

#### 3.2 Thread Safety, Locking & Lifetime
- `check_content_filter_rules` acquires mutex `html_ctx + 0x78` (recursion cap `0x7FFFFFFF`, error `5`/`6`).
- `get_content_script_values` acquires `pf + 0x30` (recursion cap `0x7FFFFFFF`) while reading Stealth JS, domain JS/scriptlets, and CSS/ExtendedCSS generators.
- Static tag lookup sets (`init_collapsible_tag_set` and `extract_element_resource_url`) use MSVC thread-safe local static initialization (`_Init_thread_header` guard).
- `AGHtmlElementRemovedEvent` string pointers are valid only during the synchronous `cbd_onHtmlElementRemoved` callback.

---

### 4. Edge Cases, Workarounds & Failure Modes

| Condition / Failure | Observed Handling / Fallback | Impact if Omitted |
|---|---|---|
| Unclosed parent element containing child elements | `on_end_tag_not_found` sets end offset to last child's end position | Drops parent or removes rest of document |
| Stray closing tag (`</div>` with no open `<div>`) | `process_end_tag` scans stack, logs `"Start tag not found"`, drops tag | Corrupts element stack and mis-matches later `$$` rules |
| `min-length > max-length` in `$$` rule | Rejected during `extract_html_attributes` | Rule can never match, wastes CPU |
| `tag-content`, `wildcard`, `min/max-length`, or `:contains` on parent selector | Explicitly forbidden (`is_target == 0`) | Ambiguous streaming buffer retention |
| Multiple regex `:contains` or regex `:contains` + `wildcard` | Explicitly rejected | Conflicting PCRE2 matchers on same node |
| Non-HTML `Content-Type` (`text/xml`, `application/xml`) | Routed to XML parser instead of HTML parser | Corrupts XML namespaces / self-closing tags |
| Strict page `<meta http-equiv="Content-Security-Policy">` | `process_meta_csp` rewrites tag to allow AdGuard's local injection host | Browser blocks injected `content-script` and CSS |
| Malformed `css` genericness query param (non-int or overflow) | Logged & disables CSS injection (`is_valid = false`) | Crash or wrong generic CSS rules injected |
| Missing/unparseable `app` query param | Logged; matches rules without app filter | Fails to inject any cosmetics for unrecognized app |

---

### 5. Clean-Room Open-Source Design Spec

- **Module Boundaries:**
  1. `html_stream_parser`: byte-streaming tokenizer emitting `StartTag`, `Text`, `EndTag` events with exact byte offsets and tolerant stack recovery (`last child end` + stray close drop); bypass to XML mode for `text/xml` / `application/xml`.
  2. `html_rule_engine`: parses `$$`/`$@$` rules with tag name, attribute map (presence / exact-empty / substring), `min-length`/`max-length`, and `:contains`/`:has-text`/`:abp-contains` (literal or PCRE2/RE2 regex); forbids content predicates on parent selectors.
  3. `collapse_engine`: matches resource URLs extracted from `src`/`data-rocketsrc`/`data-src` (8 tags), `href` (`a`, `link`), and `object`.
  4. `meta_rewriter`: extracts `Content-Language` and updates `<meta http-equiv="Content-Security-Policy">` to permit the local content-script origin/nonce.
  5. `cosmetic_bundle_server`: builds and serves a minimal open-source injection payload (`commonCss`, `specificCss`, `extendedCssRules`, `script`, `nonce`, `filteringContext`, `verbose`) driven by query params (`ts`, `dmn`, `app`, `css`, `js`, `rel`, `rji`).
- **Intentional Redesigns:** Bundle MIT-licensed ExtendedCSS or clean-room `:has`/`:is` native CSS selectors; omit IE-legacy compatibility bundle (`content-script for Internet Explorer`).

---

### 6. Verification Test Vectors & Acceptance Criteria

| # | Input | Expected Output |
|---:|---|---|
| 1 | `Content-Type: application/xml` | Routed to XML parser (`dispatch_parser_by_content_type`) |
| 2 | `Content-Type: text/html; charset=utf-8` | Routed to HTML parser (`is_html = 1`) |
| 3 | `$$div[min-length="100"][max-length="50"]` | Rejected (`min > max`) |
| 4 | `$$div:contains(a):contains(b)` | Rejected (duplicate non-regex `:contains`) |
| 5 | `$$div[tag-content="foo"] > span` | Rejected (`tag-content` forbidden on parent selector) |
| 6 | `$$script:has-text(/bad/i)` | Accepted; compiled PCRE2 regex (`flags \| 0x1203`) |
| 7 | `<div><p>hi</p>` (unclosed `<div>`) | `on_end_tag_not_found` closes `<div>` at end of `</p>` |
| 8 | `<p>hi</p></div>` (stray `</div>`) | Dropped with debug log `"Start tag not found"` |
| 9 | `<img data-rocketsrc="https://ads.example/a.png">` | URL extracted via fallback `src → data-rocketsrc → data-src` |
| 10 | `<a href="https://ads.example/click">` | URL extracted via `href` table |
| 11 | `<meta http-equiv="Content-Security-Policy" content="script-src 'self'">` | Rewritten via `<meta {}="{}" content="{}"/>` allowing local host |
| 12 | `css=abc` on content-script URL | Logged as invalid (`0x16`), CSS injection skipped |

**Checklist:**
- [ ] All `3` supported pseudo-classes (`:contains`, `:has-text`, `:abp-contains`) implemented.
- [ ] Parent selector content restrictions enforced.
- [ ] `AGModifiedContentReason` flags (`MCR_HTML_ELEM_REMOVED=2`, `MCR_COSMETIC_RULE=4`) match spec.
- [ ] Collapse tag tables (`8` `src` + `1` `object` + `2` `href`) verified.

---

### 7. UI / AI Studio Contract

| Key / Control | Type | Default | Valid Range / Enum | Notes / Error States |
|---|---|---|---|---|
| `log.modified_content_reason` | bitmask | `0` | `AGModifiedContentReason (0..0x40)` | Badges: `HTML Removed (2)`, `Cosmetic (4)` |
| `html.dev_timing_comments` | `bool` | `false` | `true` / `false` | Controlled by dev mode flag (`flags >> 3 & 1`) |
| `html.removed_event` | struct | — | `AGHtmlElementRemovedEvent` | Displayed in Filtering Log HTML rule details |
| `cosmetics.extended_css_version` | string | `"2.0.52"` | read-only | Bundled `@adguard/extended-css` version string |
| `cosmetics.content_script_version` | string | `"3.3.2"` | read-only | Bundled content-script version string |

---

### 8. Open Questions, Known Gaps & Hand-Off Notes

- **`UNVERIFIED` — Remaining `3` integer query param keys in `<script>` format template (`0x1806d2110`):** `ts`, `dmn`, `app`, `css`, `js`, `rel`, `rji` are verified verbatim; exact parameter names for the remaining integer slots in `buildHtmlHeadContent` (`0x1806d21c0`) were not decompiled in this batch.
- **`UNVERIFIED` — `extract_object_url` (`0x1801c71e0`):** Attribute inspection order for `<object>` tags (e.g., `data` vs `codebase` vs `<param>`) was not decompiled.
- **`UNVERIFIED` — `htmlfilter_match_element` (`0x1802d87a0`), `generate_css_and_extcss` (`0x1802d2570`), `generate_js_and_scriptlets` (`0x18023e4b0`), and `update_meta_csp_for_injection` (`0x1801af6b0`):** High-level contracts and callers are verified; exact internal selector serialization and CSP directive merging rules were not decompiled in full.
- **`UNVERIFIED` — Exact `nonce` extraction helper:** `nonce` placeholder exists in the `<script>` tag and JS envelope, but the exact HTTP-header / meta-tag nonce extraction precedence was not decompiled in this batch.
- **Out of Scope:** Service Worker injection (`content-script service worker - v3.3.2`, `MCR_SERVICE_WORKER_INJECT = 64`) and scriptlets syntax/execution are covered in Micro-Phase **`4.4`**.

---

## Micro-Phase `4.4` — Content Editors (`$replace`, `$jsonprune`, `$xmlprune`, `$hls`, ServiceWorker) & Scriptlets
- **Status:** `[x] Verified` | **Depth:** `Spec Ready`
- **Targets:**
  - `x64\AdguardCore.dll` — SHA-256: `46326C682C582DB162B452774FC226DABDC0218161A7270B40192A00096FA3AC`
  - `Adguard.Core.dll` — SHA-256: `960158CE18DEE30FA6EDA4621F3B607E7E8644D55DA1493531E6305AD94CCD3F`

### 1. Observed Anchors & Symbol Map

Every native symbol referenced by this micro-phase is mapped below. All remaining sections use semantic names (with raw VAs only once where helpful).

| Ghidra Symbol | Suggested Semantic Name | Binary | Signature / Purpose | Verification Source |
|---|---|---|---|---|
| `FUN_18018a6c0` | `apply_replace_rules` | `AdguardCore.dll` | Reads slot `0x30` (`replace`), decodes body charset, runs blocking rules sequentially, re-encodes, sets `MCR_REPLACE_RULE (0x01)` | Decompile |
| `FUN_18025c550` | `urlfilter_applyreplace` | `AdguardCore.dll` | Checks `is_replace_rule (0x20)`, compiles `/pat/rep/flags`, runs PCRE2 substitution | Decompile |
| `FUN_18025cb80` | `urlfilter_compile_replace_rule` | `AdguardCore.dll` | Parses `/pattern/replacement/flags`; accepts only `i` (`0x08`) & `s` (`0x20`); auto-adds UTF-8 (`0x80000`) on non-ASCII | Decompile |
| `FUN_18025bde0` | `urlfilter_apply_replace_rule` | `AdguardCore.dll` | Invokes PCRE2 substitute with flags `0x2700` | Decompile |
| `FUN_180190a90` | `should_inject_sw_bundle` | `AdguardCore.dll` | Checks capability `0x11` and rejects injection if URL or referrer has `$document`/`$jsinject` whitelist | Decompile |
| `FUN_18018c970` | `build_sw_bundle_config` | `AdguardCore.dll` | Emits `swCacheTimestampUrl` (`{}://{}/ts`), `swCacheCheckInterval` (`"60000"`), `verbose` (`devFlags & 8`) | Decompile + PE bytes |
| `FUN_18018ad50` | `apply_sw_injection` | `AdguardCore.dll` | Prepends `content-script service worker v3.3.2` bundle to SW response, sets `MCR_SERVICE_WORKER_INJECT (0x40)` | Decompile |
| `FUN_180273e10` | `urlfilter_applyhls` | `AdguardCore.dll` | Verifies 4-entry HLS magic table, splits lines, removes matched segments/tags, rejoins with `\n` | Decompile + PE bytes |
| `FUN_1802722e0` | `hls_process_line` | `AdguardCore.dll` | Per-line HLS parser callback handling `#EXT-X-*` / `#UPLYNK-*` tags (internals `UNVERIFIED`) | Decompile (caller) |
| `FUN_180275200` | `jsonprune_extract` | `AdguardCore.dll` | Allocates `0x30`-byte rule; empty allowed only for whitelist; unescapes `\`, compiles JSON prune AST (`jsonprune.cpp`) | Decompile |
| `FUN_180275020` | `jsonprune_copy_compiled` | `AdguardCore.dll` | Clones compiled `0x30`-byte JSON prune rule | Decompile |
| `FUN_180295fe0` | `jsonprune_compile_ast` | `AdguardCore.dll` | Parses/compiles JSON prune expression using `nlohmann::json` (internals `UNVERIFIED`) | Decompile (caller) |
| `FUN_18028b4f0` | `xmlprune_extract` | `AdguardCore.dll` | Allocates `0x38`-byte rule; compiles `pugixml` XPath; enforces node-set return type (`*(u8*)(*q+1) == 1`) | Decompile |
| `FUN_18028a6b0` | `urlfilter_applyxmlprune` | `AdguardCore.dll` | Skips UTF-8 BOM, parses XML (`0x137f`), evaluates XPath, removes element & attribute nodes, serializes (`options=4`) | Decompile |
| `FUN_18027d5e0` | `pugixml_compile_xpath` | `AdguardCore.dll` | Compiles XPath expression via embedded `pugixml` | Decompile (caller) |
| `FUN_18023f870` | `scriptlets_parse_rule` | `AdguardCore.dll` | Parses `("name", "arg0", ...)`; disallows mixed quotes, trailing chars, and arg buffer overflow | Decompile |
| `FUN_1802403a0` | `scriptlets_rule_apply` | `AdguardCore.dll` | Skips whitelist (`flags & 1`), indexes `0x118`-byte entry (`101` scriptlets), emits `corelibs v1.23.5` JS wrapper | Decompile + PE bytes |
| `FUN_1802d9570` / `FUN_1802d96f0` | `charset_decode` / `charset_encode` | `AdguardCore.dll` | Converts HTTP response bytes to/from UTF-8 around `$replace` rules | Decompile (caller) |
| `FUN_18036c1d0` | `pcre2_substitute` | `AdguardCore.dll` | Executes PCRE2 regex substitution (`flags=0x2700`) | Decompile (caller) |
| `FUN_180194170` | `set_modified_content_reason` | `AdguardCore.dll` | ORs `AGModifiedContentReason` bit into response metadata | Decompile (caller) |

> **Embedded Data Counts Verified Directly in `AdguardCore.dll`:**
> - **`101`** embedded scriptlet JS functions (`"scriptlet": "function ..."`), wrapper reports `engine:"corelibs",version:"1.23.5"`.
> - **`44`** embedded redirect resource entries (`"aliases": [...]`), e.g., `1x1-transparent.gif`, `2x2-transparent.png`, `noopjs`, `noopcss`, `google-analytics_analytics.js`.
> - Service Worker bundle: `/* content-script service worker - v3.3.2 - 12/1/2026 */` (`cacheName="adguard-sw-cache-state"`, `stateUrl="https://adguard-sw-state.local/last-restart-timestamp"`).

---

### 2. Byte-Level Data Structures, Enums & Wire/IPC Contracts

#### 2.1 `AGModifiedContentReason` Flags Owned by `4.4` (`Adguard.Core.dll`)

| Value | Hex | Name | Producer |
|---:|---|---|---|
| `1` | `0x01` | `MCR_REPLACE_RULE` | `apply_replace_rules` (`0x18018a6c0`) |
| `8` | `0x08` | `MCR_HLS_RULE` | `urlfilter_applyhls` (`0x180273e10`) |
| `16` | `0x10` | `MCR_JSONPRUNE_RULE` | `$jsonprune` editor |
| `32` | `0x20` | `MCR_XMLPRUNE_RULE` | `urlfilter_applyxmlprune` (`0x18028a6b0`) |
| `64` | `0x40` | `MCR_SERVICE_WORKER_INJECT` | `apply_sw_injection` (`0x18018ad50`) |

#### 2.2 `$replace` Regex Flags (`urlfilter_compile_replace_rule` `0x18025cb80`)

| Syntax Flag | PCRE2 Bit | Meaning | Constraint |
|---|---|---|---|
| `i` | `0x00008` | Case-insensitive | Duplicate rejected |
| `s` | `0x00020` | Dot matches newline (`DOTALL`) | Duplicate rejected |
| *(auto)* | `0x80000` | UTF-8 mode | Enabled automatically if any pattern byte has high bit set (`< 0` signed) |
| *(substitute)* | `0x02700` | PCRE2 substitute flags | Passed to `pcre2_substitute` (`0x18036c1d0`) |

> Any other flag character after the closing `/` is rejected (`"found unknown regex option"`).

#### 2.3 HLS Magic Table (`0x1807a6450..0x1807a6490`, all `4` entries)

| # | Byte Length | Exact Prefix |
|---:|---:|---|
| `1` | `8` | `#EXTM3U\n` |
| `2` | `9` | `#EXTM3U\r\n` |
| `3` | `21` | `#EXT-X-VMAP-AD-BREAK\n` |
| `4` | `22` | `#EXT-X-VMAP-AD-BREAK\r\n` |

**Recognized HLS Tags (`.rdata` `0x1807a6700..0x1807a6830`):** `#EXT-X-KEY`, `#EXT-X-MAP`, `#UPLYNK-SEGMENT`, `#UPLYNK-KEY`, `#EXTINF`, `#EXT-X-BYTERANGE`, `#EXT-X-DISCONTINUITY`, `#EXT-X-PROGRAM-DATE-TIME`, `#EXT-X-STREAM-INF`, `KEYFORMAT`, `"identity"`.

#### 2.4 Compiled Rule Struct Sizes

| Modifier | Struct Size | Layout Summary |
|---|---:|---|
| `$jsonprune` | `0x30` (`48` B) | `+0x00`: `std::string` raw expression (`32` B); `+0x20`: compiled AST matcher (`16` B) |
| `$xmlprune` | `0x38` (`56` B) | `+0x00`: `std::string` raw XPath (`32` B); `+0x20`: `pugixml` compiled query handle (`8` B); `+0x28`: error description (`8` B); `+0x30`: error offset (`8` B) |
| Scriptlet entry | `0x118` (`280` B) | Array indexed by scriptlet ID (`101` entries); `+0x108`: JS body pointer; `+0x110`: JS body length |

#### 2.5 Service Worker Bundle Configuration (`build_sw_bundle_config` `0x18018c970`)

| Key | Value / Default | Source |
|---|---|---|
| `swCacheTimestampUrl` | `"{scheme}://{host}/ts"` (`scheme` defaults to `"https"` if not `http`/`https`) | Injected config |
| `swCacheCheckInterval` | `"60000"` (`60,000 ms` = `60 s`, also `6e4` fallback in JS) | `0x1805e8138` |
| `verbose` | `"true"` / `"false"` | `(AGCApiGetDeveloperModeFlags() & 8) != 0` |
| *(internal)* `cacheName` | `"adguard-sw-cache-state"` | JS bundle literal |
| *(internal)* `stateUrl` | `"https://adguard-sw-state.local/last-restart-timestamp"` | JS bundle literal |

#### 2.6 Scriptlet Invocation Wire Format (`0x18079f3c0..0x18079f428`)

```js
(<fn>)({api:api,name:"<name>",engine:"corelibs",version:"1.23.5",verbose:<devFlags&2>[,ruleText:<escaped>]},[<arg0>,<arg1>,]);\n
```
- Notice the **dev-flag bit split**: scriptlets check **`devFlags & 2`** (and emit `,ruleText:<escaped>` only when set), whereas content-script and SW injection check **`devFlags & 8`**.

---

### 3. Control Flow, State Machine & Diagrams

```mermaid
flowchart TD
    BODY["Full HTTP Response Body (after decompression)"] --> SW{"Service Worker response?"}
    SW -- Yes --> SWCHK["should_inject_sw_bundle ($document/$jsinject whitelist?)"]
    SWCHK -- Allow --> SWINJ["Prepend SW v3.3.2 cache invalidation bundle (MCR_SERVICE_WORKER_INJECT=0x40)"]
    SWCHK -- Skip --> DONE["Forward Response"]
    SW -- No --> REP{"slot 0x30 ($replace) rules?"}
    REP -- Yes --> RRUN["charset_decode -> sequential PCRE2 sub (0x2700) -> charset_encode (MCR_REPLACE_RULE=0x01)"]
    REP -- No --> TYP{"Content-Type / Magic"}
    RRUN --> TYP
    TYP -- "HLS magic (4 entries)" --> HLS["urlfilter_applyhls: split lines -> prune tags/segments -> join '\\n' (MCR_HLS_RULE=0x08)"]
    TYP -- JSON --> JP["jsonprune AST prune (MCR_JSONPRUNE_RULE=0x10)"]
    TYP -- XML --> XP["urlfilter_applyxmlprune: skip BOM -> parse 0x137f -> XPath remove elem/attr -> write (MCR_XMLPRUNE_RULE=0x20)"]
    TYP -- HTML --> SCR["scriptlets_rule_apply: #%#//scriptlet -> corelibs v1.23.5 wrapper in content-script (4.3)"]
    HLS --> DONE
    JP --> DONE
    XP --> DONE
    SCR --> DONE
```

#### 3.1 Key Algorithms (Language-Agnostic Pseudocode)

```text
function compile_replace_rule(raw):
    // expects "/pattern/replacement/flags"
    if raw is empty or raw[0] != '/': return ERROR
    (pattern, rest) = split_unescaped(raw[1..], '/')
    if rest is empty: return ERROR("no replacement")
    (replacement, flags_str) = split_unescaped(rest, '/')
    pcre_flags = 0x80000 if any_byte_non_ascii(pattern) else 0
    for ch in flags_str:
        if ch == 'i': reject_if_set(pcre_flags, 0x08); pcre_flags |= 0x08
        else if ch == 's': reject_if_set(pcre_flags, 0x20); pcre_flags |= 0x20
        else: return ERROR("unknown regex flag")
    regex = pcre2_compile(pattern, pcre_flags)
    return CompiledReplace { regex, replacement }

function apply_xmlprune(xml_bytes, rules):
    if rules.all_whitelist(): return UNMODIFIED
    if xml_bytes starts with [0xEF, 0xBB, 0xBF]: xml_bytes = xml_bytes[3..]
    doc = pugixml_parse(xml_bytes, options=0x137f)
    if parse_error or trailing_lt_char: return UNMODIFIED
    removed_any = false
    for rule in rules where not rule.is_whitelist:
        nodes = rule.xpath.evaluate_node_set(doc)
        if nodes is empty: continue
        removed_any = true
        for item in nodes:
            if item.is_element_node: item.parent.remove_child(item)
            else if item.is_attribute_node: item.parent.remove_attribute(item)
    return pugixml_serialize(doc, options=4) if removed_any else UNMODIFIED

function parse_scriptlet_call(text):
    // expects ('name', 'arg1', ...) — single quote style per rule
    expect '('
    quote = expect_one_of("'", '"')
    name = read_quoted(quote)
    args = []
    while peek() == ',':
        consume(','); args.append(read_quoted(quote))
        if len(args) > MAX_ARGS: return ERROR
    expect ')'
    if not at_end(): return ERROR("trailing characters")
    return ScriptletCall { name, args }
```

#### 3.2 Thread Safety, Locking & Lifetime
- `apply_replace_rules` acquires `pf + 0x30` (recursion cap `0x7FFFFFFF`) across the rule-evaluation loop; each body is decoded/re-encoded locally per request.
- `urlfilter_applyxmlprune` allocates an isolated `pugixml` document arena per response and frees all arena pages and heap strings before returning.
- `scriptlets_rule_apply` reads immutable `0x118`-byte descriptors from the preloaded `101`-entry scriptlet table (lazy-initialized once per entry if body pointer is null).
- Service Worker injection builds config JSON per request with no shared mutable state.

---

### 4. Edge Cases, Workarounds & Failure Modes

| Condition / Failure | Observed Handling / Fallback | Impact if Omitted |
|---|---|---|
| `$replace` pattern contains non-ASCII UTF-8 bytes | Auto-sets PCRE2 UTF-8 flag `0x80000` | Multi-byte chars split/corrupted during regex replace |
| `$replace` uses flag other than `i` or `s` (e.g., `g`, `m`) | Explicitly rejected (`found unknown regex option`) | Silent flag drop or wrong match semantics |
| `$hls` response lacks `#EXTM3U` / `#EXT-X-VMAP-AD-BREAK` magic line | Returns unmodified immediately | Corrupts arbitrary text/binary responses |
| `$hls` matches only exception (`@@`) rules | Logs `"All of the matched rules are exceptions"`, leaves unmodified | Unnecessary playlist re-serialization |
| `$xmlprune` XPath returns scalar/boolean/string instead of node set | Rejected at compile time (`XPath query must return a node set`) | Crash or no-op during removal loop |
| XML body starts with UTF-8 BOM (`0xEF 0xBB 0xBF`) | Stripped before passing buffer to `pugixml` | Parse failure on BOM-prefixed feeds/VAST XML |
| XML body has trailing `<` truncation byte | `cVar6 == '<'` aborts modification safely | Emits truncated/broken XML |
| Scriptlet call mixes `'` and `"` quotes | Rejected (`different kinds of quotes are not allowed`) | Quote-escape confusion |
| Scriptlet call has trailing chars after `)` | Rejected (`some characters found after rule text end`) | JS syntax injection / malformed rule |
| Service Worker scope matches `$document` or `$jsinject` whitelist | `should_inject_sw_bundle` skips prepending bundle | Breaks allowlisted sites' offline/SW behavior |

---

### 5. Clean-Room Open-Source Design Spec

- **Module Boundaries:**
  1. `replace_editor`: charset-aware full-body regex editor supporting `/pat/rep/[is]` with automatic UTF-8 detection and PCRE2/Rust `regex` substitution.
  2. `hls_editor`: line-oriented M3U8/VMAP segment pruner gated by the `4` magic lines, recognizing `#EXT-X-*` & `#UPLYNK-*` tags.
  3. `json_pruner`: JSON AST pruner (`serde_json` / `nlohmann::json`) supporting empty whitelist allowlisting and backslash unescaping.
  4. `xml_pruner`: BOM-tolerant XML parser (`roxmltree`/`sxd-xpath` or `pugixml`) enforcing node-set XPath expressions and deleting element + attribute nodes.
  5. `scriptlet_runtime`: strict single-quote-style `#%#//scriptlet(...)` parser + curated open-source scriptlet library (`@adguard/scriptlets` MIT/Apache compatible) wrapped with `{ api, name, engine, version, verbose }`.
  6. `sw_cache_invalidator`: optional SW response prepender polling `https://<host>/ts` every `60,000 ms` to flush stale filtered caches after rule/filter reloads.
- **Intentional Redesigns:** Prefer explicit `g` flag awareness or documented always-global semantics in `$replace`; enforce strict CSP/nonce propagation when injecting scriptlets; allow opting out of Service Worker injection per domain.

---

### 6. Verification Test Vectors & Acceptance Criteria

| # | Input | Expected Output |
|---:|---|---|
| 1 | `$replace=/foo/bar/g` | Rejected (`unknown regex option 'g'`) |
| 2 | `$replace=/foo/bar/ii` | Rejected (`duplicate regex option 'i'`) |
| 3 | `$replace=/café/tea/i` | Accepted; PCRE2 flags `0x80008` (`UTF8 \| CASELESS`) |
| 4 | `$hls` on body `"hello world"` | Unmodified (fails 4-entry magic check) |
| 5 | `$hls` on `#EXTM3U\n...` with only `@@` exception rules | Unmodified |
| 6 | `$xmlprune=` (blocking) | Rejected (modifier value required) |
| 7 | `@@\|\|example.com^$xmlprune` (whitelist) | Accepted (exempts XML pruning) |
| 8 | `$xmlprune=count(//ad)` | Rejected (`XPath query must return a node set`) |
| 9 | `$xmlprune=//Ad` on BOM-prefixed `\xEF\xBB\xBF<VAST><Ad/></VAST>` | BOM skipped; `<Ad/>` removed |
| 10 | `#%#//scriptlet('set-constant', "x")` | Rejected (mixed quotes `'` and `"`) |
| 11 | `#%#//scriptlet('abort-on-property-read', 'foo')` | Emits `(<fn>)({api:api,name:"abort-on-property-read",engine:"corelibs",version:"1.23.5",verbose:false},['foo',]);\n` |
| 12 | SW response on `@@\|\|example.com^$document` | `should_inject_sw_bundle` returns `false`; SW unmodified |

**Checklist:**
- [ ] All `5` `AGModifiedContentReason` bits (`1, 8, 16, 32, 64`) set on matching editors.
- [ ] `$replace` UTF-8 auto-flag (`0x80000`) & `{i,s}` restriction enforced.
- [ ] All `4` HLS magic lines checked before playlist parsing.
- [ ] `devFlags & 2` (scriptlets) vs `devFlags & 8` (content-script/SW) respected.

---

### 7. UI / AI Studio Contract

| Key / Control | Type | Default | Valid Range / Enum | Notes / Error States |
|---|---|---|---|---|
| `log.modified_content_reason` | bitmask | `0` | `1, 8, 16, 32, 64` | Badges: `Replace`, `HLS`, `JSONPrune`, `XMLPrune`, `SW` |
| `sw.cache_check_interval_ms` | `uint32` | `60000` | `>= 1000` | Interval for SW cache invalidation polling |
| `scriptlets.engine_version` | string | `"1.23.5"` | read-only | CoreLibs scriptlets runtime version |
| `scriptlets.count` | `uint32` | `101` | read-only | Bundled scriptlet functions count |
| `redirect_resources.count` | `uint32` | `44` | read-only | Bundled redirect stub entries count |
| `dev.scriptlet_verbose` | `bool` | `false` | `devFlags & 2` | Adds `,ruleText:...` and enables verbose scriptlet logs |
| `dev.sw_verbose` | `bool` | `false` | `devFlags & 8` | Enables verbose SW cache logs |

---

### 8. Open Questions, Known Gaps & Hand-Off Notes

- **`UNVERIFIED` — Exact evaluation ordering across `$replace` vs `$jsonprune` vs `$xmlprune` vs `$hls` in `AGFilterContent`:** Individual editor routines and their `MCR_*` flags are verified; the outer orchestrator function sequencing them when multiple editor types match the same response was not decompiled in this batch.
- **`UNVERIFIED` — `hls_process_line` (`0x1802722e0`):** Exact segment-boundary deletion rules linking `#EXTINF` / `#EXT-X-BYTERANGE` / `#EXT-X-DISCONTINUITY` / `#EXT-X-KEY` / `#UPLYNK-SEGMENT` lines were not decompiled.
- **`UNVERIFIED` — `jsonprune_compile_ast` (`0x180295fe0`):** Full JSONPath subset / wildcard grammar supported by `jsonprune.cpp` (`nlohmann::json`) was not decompiled.
- **`UNVERIFIED` — Exact unescape character sets (`0x1807a6a80` for `$jsonprune`, `0x1807a6ba0` for `$xmlprune`):** Both invoke `unescape(slice, chars, '\\')` (`0x5c`); exact target `ffstr` character lists were not dereferenced.
- **Cross-Phase Note (`4.2`):** `referrerpolicy_extract` (`0x1807a6968`) was spotted adjacent to `jsonprune_extract`: non-exception `$referrerpolicy` requires a value consisting solely of `a-z`, `A-Z`, and `','`.
- **Out of Scope:** uBO/ABP scriptlet alias compatibility matrix beyond verified `corelibs v1.23.5` invocation wrapper.

---

## Micro-Phase `4.5` — Stealth Mode Engine & Parental Control + SafeBrowsing V2
- **Status:** `[x] Verified` | **Depth:** `Spec Ready`
- **Targets:**
  - `x64\AdguardCore.dll` — SHA-256: `46326C682C582DB162B452774FC226DABDC0218161A7270B40192A00096FA3AC`
  - `Adguard.Core.dll` — SHA-256: `960158CE18DEE30FA6EDA4621F3B607E7E8644D55DA1493531E6305AD94CCD3F`

### 1. Observed Anchors & Symbol Map

Every native symbol referenced by this micro-phase is mapped below. All remaining sections use semantic names (with raw VAs only once where helpful).

| Ghidra Symbol | Suggested Semantic Name | Binary | Signature / Purpose | Verification Source |
|---|---|---|---|---|
| `FUN_1801d0cf0` | `stealth_apply_user_agent` | `AdguardCore.dll` | Spoofs `User-Agent`, parses CH-UA fields, strips/replaces all `10` `Sec-Ch-Ua*` headers, sets `ASMO_HIDE_USER_AGENT (0x10)` | Decompile + PE table |
| `FUN_1801d15a0` | `stealth_filter_create` | `AdguardCore.dll` | Allocates `0x30`-byte `StealthmodeFilter` processing unit if enabled (`+0x30`) | Decompile |
| `FUN_1801d2ac0` | `stealth_get_script_query` | `AdguardCore.dll` | Builds URL-encoded stealth script query string (`stealth=1\|0`, `st-ua`, `st-ch-*`, `st-wrtc`, `st-push`, `st-loc`, `st-flash`, `st-java`, `st-ref`, `st-dnt`, `st-1pcttl`) | Decompile + PE bytes |
| `FUN_1801d5250` | `stealth_process_http_request` | `AdguardCore.dll` | Request pipeline: `hideIp`, `hideUserAgent`, `DNT`/`Sec-GPC`, 1p cookie clamp, `X-Client-Data`, `Referer`, and 3p-only cookie/`If-None-Match`/`Authorization` | Decompile + PE bytes |
| `FUN_1801d5fa0` | `stealth_process_http_response` | `AdguardCore.dll` | Response pipeline: clamps 1p cookies, and on 3p responses clamps 3p cookies & removes `ETag` | Decompile + PE bytes |
| `FUN_1801d6440` | `stealth_append_encoded_kv` | `AdguardCore.dll` | URL-encodes value (`0x180363190`) and appends `{}={}` query token | Decompile |
| `FUN_1801d65e0` | `stealth_append_query_token` | `AdguardCore.dll` | Appends raw query key/pair token onto query builder buffer | Decompile (caller) |
| `FUN_1801d6d80` | `stealth_should_be_applied` | `AdguardCore.dll` | Checks global/per-request stealth eligibility (internals `UNVERIFIED`) | Decompile (caller) |
| `FUN_1801d1150` | `stealth_is_option_allowed` | `AdguardCore.dll` | Checks per-option `$stealth=<opt>` exception rule (`0..14`) | Decompile (caller) |
| `FUN_1801d24e0` | `stealth_generate_user_agent` | `AdguardCore.dll` | Produces spoofed UA from `CustomUserAgent` or preset generator (internals `UNVERIFIED`) | Decompile (caller) |
| `FUN_1801d4d60` | `stealth_parse_ch_ua` | `AdguardCore.dll` | Parses UA string into CH-UA brand/mobile/platform struct (internals `UNVERIFIED`) | Decompile (caller) |
| `FUN_1801d5050` | `stealth_replace_ch_ua_header` | `AdguardCore.dll` | Writes spoofed value for matching `Sec-Ch-Ua*` header if CH-UA struct populated | Decompile (caller) |
| `FUN_1801d2330` | `stealth_generate_referrer` | `AdguardCore.dll` | Computes replacement `Referer` from `CustomReferrer` or origin (internals `UNVERIFIED`) | Decompile (caller) |
| `FUN_1801d7110` | `stealth_should_hide_referrer` | `AdguardCore.dll` | Evaluates `hideSearchQueries` / `removeReferrerFromThirdPartyRequests` applicability | Decompile (caller) |
| `FUN_1801d6720` | `stealth_clamp_request_cookies` | `AdguardCore.dll` | Clamps/strips cookies in HTTP request `Cookie` header (internals `UNVERIFIED`) | Decompile (caller) |
| `FUN_1801d6890` | `stealth_clamp_response_cookies` | `AdguardCore.dll` | Clamps/strips cookies in HTTP response `Set-Cookie` header (internals `UNVERIFIED`) | Decompile (caller) |
| `FUN_1801e0970` | `stealth_is_dnt_suppressed_ua` | `AdguardCore.dll` | Returns non-zero to skip `DNT: 1` for specific UAs (`Sec-GPC: 1` still sent) | Decompile (caller) |
| `FUN_18012ced0` | `is_third_party_cookie_exempt` | `AdguardCore.dll` | Exemption check skipping 3p cookie blocking on specific requests (internals `UNVERIFIED`) | Decompile (caller) |
| `FUN_180193ce0` | `record_stealth_option` | `AdguardCore.dll` | ORs `AppliedStealthmodeOption` flag into request metadata | Decompile (caller) |
| `FUN_180194180` | `record_modified_meta_reason` | `AdguardCore.dll` | ORs `AGModifiedMetaReason` bit (`4` = `MMR_STEALTHMODE`) | Decompile (caller) |
| `FUN_1801af2b0` | `remove_http_header` | `AdguardCore.dll` | Removes named HTTP header (e.g., `X-Client-Data`, `If-None-Match`, `Authorization`, `ETag`) | Decompile (caller) |
| `FUN_1801ad840` | `set_http_header` | `AdguardCore.dll` | Sets/replaces named HTTP header (`X-Forwarded-For`, `X-Real-Ip`, `User-Agent`, `DNT`, `Sec-GPC`, `referer`) | Decompile (caller) |
| `FUN_1801c9f00` | `parental_filter_ctor` | `AdguardCore.dll` | Initializes `AGFilterParentalControl` (`0xd8` B zeroed state + whitelist/blacklist sets) | Decompile |
| `FUN_1801ca4b0` | `parental_api_response_handler` | `AdguardCore.dll` | Handles async `DCS_* (0..3)` domain check result; `DCS_BLOCKED (2)` calls `parental_build_block_response` and sets `EPCA_BLOCKED (1)` | Decompile |
| `FUN_1801cabf0` | `parental_check_child_friendliness` | `AdguardCore.dll` | Precedence: user whitelist (`+0xa8`) → user blacklist (`+0xc0` → block) → `blockAdultWebsites (+0x68)` adult check | Decompile |
| `FUN_1801caf40` | `parental_check_password` | `AdguardCore.dll` | Compares input slice against stored password (`+0x88`) when parental control active (`+0x50 != 0`) | Decompile |
| `FUN_1801cbd70` | `parental_build_block_response` | `AdguardCore.dll` | Constructs parental-control HTML block page (body `UNVERIFIED`) | Decompile (caller) |
| `FUN_1801cdcf0` | `parental_check_adult_domain` | `AdguardCore.dll` | Checks adult-site DNS/cache status when `blockAdultWebsites` is set (body `UNVERIFIED`) | Decompile (caller) |
| `FUN_1801cc6d0` | `parental_match_domain_list` | `AdguardCore.dll` | Matches host against whitelist (`+0xa8`) or blacklist (`+0xc0`) | Decompile (caller) |
| `FUN_1801bd3b0` | `safebrowsing_filter_ctor` | `AdguardCore.dll` | Initializes `SafebrowsingFilter` (`0x50` B) | Decompile |
| `FUN_1801bd730` | `safebrowsing_api_response_handler` | `AdguardCore.dll` | Maps API result (`0/1` → pass `1`, `2` → `2`, `3` → log fail & fail-open pass `1`) | Decompile |
| `FUN_1801be000` | `safebrowsing_async_local_result` | `AdguardCore.dll` | Handles `0` (safe, stat `0xd`), `1` (block warning page + flag `8`), `2` (re-check via `safebrowsing_check_lists`) | Decompile |
| `FUN_1801be580` | `safebrowsing_check_lists` | `AdguardCore.dll` | Skips browsing-security host (`_DAT_180950680`), queries `/dns-query` with cache-only flag; cache miss or error `3` fails open (`1`) | Decompile + PE bytes |
| `FUN_1801bef20` | `safebrowsing_check_script_request` | `AdguardCore.dll` | Extracts `u` query param URL, parses host, calls `safebrowsing_check_lists(flag=1)` | Decompile + PE bytes |
| `FUN_1801bf350` | `safebrowsing_filter_create` | `AdguardCore.dll` | Allocates `0x40`-byte `SafebrowsingFilter` unit when enabled | Decompile |
| `FUN_1801bf520` | `safebrowsing_script_result_response` | `AdguardCore.dll` | `4` → pass-through; `2` → reload script (`0x1801adf60`); else HTTP `200` empty OK (`0x1801ad9d0`) | Decompile |
| `FUN_1801bd880` | `safebrowsing_build_warning_response` | `AdguardCore.dll` | Builds SafeBrowsing HTML warning page (body `UNVERIFIED`) | Decompile (caller) |
| `adg_safebrowsing_process_http_response` | `adg_safebrowsing_process_http_response` | `AdguardCore.dll` | Exported SafeBrowsing V2 HTTP response processor @ `0x180243b80` (body `UNVERIFIED`) | Symbol list |
| `adg_safebrowsing_update` | `adg_safebrowsing_update` | `AdguardCore.dll` | Exported SafeBrowsing V2 DB update entry @ `0x180243cc0` (body `UNVERIFIED`) | Symbol list |
| `_DAT_180950680` | `sb_browsing_security_domain` | `AdguardCore.dll` | Configured SafeBrowsing lookup domain skipped from self-checking | Decompile |

---

### 2. Byte-Level Data Structures, Enums & Wire/IPC Contracts

#### 2.1 `AppliedStealthmodeOption` (`Int32` flags, `Adguard.Core.AGApi.AGCApi`)

| Value | Hex | Name | Internal Option Index |
|---:|---|---|---|
| `0` | `0x0000` | `ASMO_NONE` | — |
| `1` | `0x0001` | `ASMO_HIDE_REFERRER` | `8` |
| `2` | `0x0002` | `ASMO_BLOCK_FIRST_PARTY_COOKIES` | `0` |
| `4` | `0x0004` | `ASMO_BLOCK_THIRD_PARTY_COOKIES` | `1` |
| `8` | `0x0008` | `ASMO_HIDE_IP` | `5` |
| `16` | `0x0010` | `ASMO_HIDE_USER_AGENT` | `9` |
| `32` | `0x0020` | `ASMO_SEND_DO_NOT_TRACK_SIGNALS` | `4` |
| `64` | `0x0040` | `ASMO_REMOVE_XCLIENT_DATA_HEADER` | `3` |
| `128` | `0x0080` | `ASMO_DISABLE_THIRD_PARTY_CACHE` | `2` |
| `256` | `0x0100` | `ASMO_BLOCK_THIRD_PARTY_AUTHORIZATION` | `6` |
| `512` | `0x0200` | `ASMO_PREVENT_WEBRTC_IP_LEAK` | `10` |
| `1024` | `0x0400` | `ASMO_BLOCK_BROWSER_PUSH_API` | `11` |
| `2048` | `0x0800` | `ASMO_BLOCK_BROWSER_LOCATION_API` | `12` |
| `4096` | `0x1000` | `ASMO_BLOCK_BROWSER_FLASH` | `13` |
| `8192` | `0x2000` | `ASMO_BLOCK_BROWSER_JAVA` | `14` |
| `16384` | `0x4000` | `ASMO_ANTI_DPI` | *(handled in `3.5`)* |

#### 2.2 `AGProxyStealthmodeConfig` (`ValueType`, `22` fields, `Adguard.Core.dll`)

| # | Field | Type | Native Offset (`StealthmodeFilter`) | Notes |
|---:|---|---|---|---|
| `1` | `enabled` | `Boolean` | `+0x30` | Master toggle |
| `2` | `blockThirdPartyCookies` | `Boolean` | `+0x31` | 3p requests/responses only |
| `3` | `blockThirdPartyCookiesMin` | `Int32` | `+0x34` | TTL in minutes |
| `4` | `blockFirstPartyCookies` | `Boolean` | `+0x38` | 1p requests/responses |
| `5` | `blockFirstPartyCookiesMin` | `Int32` | `+0x3c` | TTL in minutes (`st-1pcttl=<int32>`) |
| `6` | `disableThirdPartyCache` | `Boolean` | `+0x40` | Strips `If-None-Match` (req) & `ETag` (resp) on 3p |
| `7` | `removeXClientDataHeader` | `Boolean` | `+0x41` | Strips `X-Client-Data` |
| `8` | `sendDoNotTrackSignals` | `Boolean` | `+0x42` | Sets `DNT: 1` (unless UA suppressed) & `Sec-GPC: 1` |
| `9` | `hideIp` | `Boolean` | `+0x43` | Sets `X-Forwarded-For` & `X-Real-Ip` |
| `10` | `CustomIp` | `IntPtr` | `+0x90` (len `+0xa0`) | Defaults to **`"208.54.104.184"`** (`0x1805d3c58`) when empty |
| `11` | `blockThirdPartyAuthorization` | `Boolean` | `+0x50` | Strips `Authorization` on 3p requests |
| `12` | `hideSearchQueries` | `Boolean` | *(sub-config)* | Feeds `stealth_should_hide_referrer` |
| `13` | `removeReferrerFromThirdPartyRequests` | `Boolean` | *(sub-config)* | Feeds `stealth_should_hide_referrer` |
| `14` | `CustomReferrer` | `IntPtr` | *(sub-config)* | Used by `stealth_generate_referrer` |
| `15` | `hideUserAgent` | `Boolean` | `+0x60` | Triggers UA spoof + CH-UA stripping |
| `16` | `CustomUserAgent` | `IntPtr` | `+0x68` | Non-zero also emits `st-ch-*` script params |
| `17` | `preventWebRtcIpLeak` | `Boolean` | `+0x70` | Emits `st-wrtc` |
| `18` | `blockBrowserPushApi` | `Boolean` | `+0x71` | Emits `st-push` |
| `19` | `blockBrowserLocationApi` | `Boolean` | `+0x72` | Emits `st-loc` |
| `20` | `blockBrowserFlash` | `Boolean` | `+0x73` | Emits `st-flash` |
| `21` | `blockBrowserJava` | `Boolean` | `+0x74` | Emits `st-java` |
| `22` | `antiDpiConfig` | `AGAntiDpiConfig` | *(see `3.5`)* | Anti-DPI processing config |

#### 2.3 Stripped & Replaced `Sec-Ch-Ua*` Header Table (`0x1806d3090..0x1806d3130`, `10` entries)

| # | Len | Header Name | Action when `hideUserAgent` active |
|---:|---:|---|---|
| `1` | `9` | `Sec-Ch-Ua` | Removed; replaced if parsed CH-UA struct non-empty |
| `2` | `14` | `Sec-Ch-Ua-Arch` | Removed; replaced if parsed CH-UA struct non-empty |
| `3` | `17` | `Sec-Ch-Ua-Bitness` | Removed; replaced if parsed CH-UA struct non-empty |
| `4` | `22` | `Sec-Ch-Ua-Full-Version` | Removed; replaced if parsed CH-UA struct non-empty |
| `5` | `27` | `Sec-Ch-Ua-Full-Version-List` | Removed; replaced if parsed CH-UA struct non-empty |
| `6` | `16` | `Sec-Ch-Ua-Mobile` | Removed; replaced if parsed CH-UA struct non-empty |
| `7` | `15` | `Sec-Ch-Ua-Model` | Removed; replaced if parsed CH-UA struct non-empty |
| `8` | `18` | `Sec-Ch-Ua-Platform` | Removed; replaced if parsed CH-UA struct non-empty |
| `9` | `26` | `Sec-Ch-Ua-Platform-Version` | Removed; replaced if parsed CH-UA struct non-empty |
| `10` | `15` | `Sec-Ch-Ua-Wow64` | Removed; replaced if parsed CH-UA struct non-empty |

#### 2.4 Stealth Script Query Parameters (`stealth_get_script_query`, `0x1806d3528..0x1806d35b8`)

Base output is **`stealth=0`** if disabled or no script option matched; otherwise **`stealth=1`** plus matching tokens:

| Key | Format | Gate / Option | `ASMO_*` Flag | Notes |
|---|---|---|---|---|
| `stealth` | `stealth=1` or `stealth=0` | `enabled && stealth_should_be_applied` | — | Flips trailing byte `'1'→'0'` if no option emitted |
| `st-ua` | `st-ua=<urlenc>` | `hideUserAgent` (`opt 9`) | `0x0010` | Spoofed `User-Agent` string |
| `st-ch-brands` | `st-ch-brands=<urlenc>` | `CustomUserAgent != null` | `0x0010` | Parsed CH-UA brands |
| `st-ch-mobile` | `st-ch-mobile=true\|false` | `CustomUserAgent != null` | `0x0010` | `"?0"` (LE `0x303f`) → `false`, else `true` |
| `st-ch-platform` | `st-ch-platform=<urlenc>` | `CustomUserAgent != null` | `0x0010` | Parsed CH-UA platform |
| `st-wrtc` | `st-wrtc` | `preventWebRtcIpLeak` (`opt 10`) | `0x0200` | Flag-only token |
| `st-push` | `st-push` | `blockBrowserPushApi` (`opt 11`) | `0x0400` | Flag-only token |
| `st-loc` | `st-loc` | `blockBrowserLocationApi` (`opt 12`) | `0x0800` | Flag-only token |
| `st-flash` | `st-flash` | `blockBrowserFlash` (`opt 13`) | `0x1000` | Flag-only token |
| `st-java` | `st-java` | `blockBrowserJava` (`opt 14`) | `0x2000` | Flag-only token |
| `st-ref` | `st-ref=<urlenc>` | 1p & `should_hide_referrer` (`opt 8`) | `0x0001` | Generated referrer URL |
| `st-dnt` | `st-dnt` | `sendDoNotTrackSignals` (`opt 4`) | `0x0020` | Flag-only token |
| `st-1pcttl` | `st-1pcttl=<int32>` | `blockFirstPartyCookies` (`opt 0`) | `0x0002` | Minutes (`blockFirstPartyCookiesMin`) |

#### 2.5 Parental Control Enums, Config & Tables

**`AGExecutedParentalControlActions` (`Int32` flags, `Adguard.Core.dll`):**

| Value | Hex | Name |
|---:|---|---|
| `0` | `0x0` | `EPCA_NONE` |
| `1` | `0x1` | `EPCA_BLOCKED` |
| `2` | `0x2` | `EPCA_MODIFIED_BY_SAFE_SEARCH` |
| `4` | `0x4` | `EPCA_EXECUTABLE_DOWNLOAD_BLOCKED` |
| `8` | `0x8` | `EPCA_CHECKED_BY_PARENTAL_CONTROL` |

**`AGProxyParentalControlConfig` (`8` fields):** `enabled (Boolean)`, `safeSearchEnabled (Boolean)`, `managedUsers (IntPtr)`, `blockExecutablesDownload (Boolean)`, `Password (IntPtr)`, `whitelist (IntPtr)`, `blacklist (IntPtr)`, `blockAdultWebsites (Boolean)`.

**`DomainCheckStatus` (`DCS_*`, `off=0x6d1150..0x6d1178`):** `DCS_UNKNOWN = 0`, `DCS_OK = 1`, `DCS_BLOCKED = 2`, `DCS_FAIL = 3`.

**SafeSearch Pattern Table (`off=0x6d1210..0x6d13d0`, `11` patterns across `9` engines):**

| # | Engine | URL Regex | Mutation Key | Mutation Value |
|---:|---|---|---|---|
| `1` | `google` | `.*google.*/search.*q=` | `safe` (query) | `active` |
| `2` | `yandex` (video) | `.*yandex.*/video/search` | `family` (query) | `1` *(x64 verified: `r12="family"`, `r13="1"`)* |
| `3` | `yandex` (search) | `.*yandex.*/(yand)?search` | `X-Yandex-Family-Search` (header) | `yes` *(x64 verified: `r14`, `r15="yes"`)* |
| `4` | `ya.ru` (video) | `.*ya\.ru.*/video/search` | `family` (query) | `1` *(x64 verified: `r12="family"`, `r13="1"`)* |
| `5` | `ya.ru` (search) | `.*ya\.ru.*/(yand)?search` | `X-Yandex-Family-Search` (header) | `yes` *(x64 verified: `r14`, `r15="yes"`)* |
| `6` | `bing` | `.*bing.*/search` | `adlt` (query) | `strict` |
| `7` | `yahoo` | `.*yahoo.*/search` | `vm` (query) | `r` *(x64 verified: `0x1806d2738`)* |
| `8` | `rambler` | `.*rambler.*/search` | `adult` (query) | `family` *(x64 verified: reuses `r12="family"` @ `0x18008916d`)* |
| `9` | `ask` | `.*ask.*/web` | `adt` (query) | `0` *(x64 verified: `0x1805d1b94` @ `0x180089236`)* |
| `10` | `duckduckgo` | `.*duckduckgo.*` | `kp` (query) | `1` *(x64 verified: reuses `r13="1"` @ `0x1800892cc`)* |
| `11` | `so.com` | `https?://(.*@)?(www\.)?so\.com/s.*` | `fr` (query) | `shaonian` |

**Executable Download Extension Blocklist (`off=0x6d11c0..0x6d1208` → `0x6d13dc..0x6d13fc`, `5` entries, all len `4`):**
`.exe`, `.msi`, `.bat`, `.cmd`, **`.src`** *(literal typo in AdGuard binary for `.scr`)*.

#### 2.6 SafeBrowsing V2 Config & Constants (`Adguard.Core.dll` + `AdguardCore.dll`)
- **`AGProxySafebrowsingConfig` (`2` fields):** `enabled (Boolean)`, `sendAnonymousStatistics (Boolean)` *(stats upload Out of Scope)*.
- **Lookup endpoint path:** `"/dns-query"` (`0x1806d1600`, len `10`) sent to configured browsing-security domain (`sb_browsing_security_domain`).
- **Script bypass query parameter:** `"u"` (`0x1805e2bb8`, len `1`).
- **Check return codes (`safebrowsing_check_lists`):** `1` = pass (safe / cache-miss-in-cache-only / error fail-open), `2` = blocked, `4` = async full-hash lookup pending.

---

### 3. Control Flow, State Machine & Diagrams

```mermaid
flowchart TD
    REQ["HTTP Request"] --> ST{"Stealthmode enabled & should_be_applied?"}
    ST -- Yes --> ST1["hideIp: X-Forwarded-For + X-Real-Ip (default 208.54.104.184)"]
    ST1 --> ST2["hideUserAgent: spoof UA + strip/replace 10 Sec-Ch-Ua* headers"]
    ST2 --> ST3["sendDoNotTrackSignals: DNT:1 (if not suppressed) + Sec-GPC:1"]
    ST3 --> ST4["1p Cookies clamp (opt 0, MMR=4) + strip X-Client-Data + hide Referer"]
    ST4 --> ST3P{"Third-Party Request?"}
    ST3P -- Yes --> ST5["3p Cookies clamp (if not exempt) + strip If-None-Match + strip Authorization"]
    ST3P -- No --> PC
    ST5 --> PC
    ST -- No --> PC

    PC{"Parental Control enabled?"}
    PC -- Yes --> PCWL{"Host in whitelist?"}
    PCWL -- Yes --> SB
    PCWL -- No --> PCBL{"Host in blacklist?"}
    PCBL -- Yes --> PCBLK["EPCA_BLOCKED (1) + parental block HTML"]
    PCBL -- No --> PCAD{"blockAdultWebsites?"}
    PCAD -- Yes --> PCDN["Adult DNS check -> DCS_BLOCKED (2) blocks"]
    PCAD -- No --> SB
    PC -- No --> SB

    SB{"SafeBrowsing enabled?"}
    SB -- Yes --> SBH{"Host == browsing-security domain?"}
    SBH -- Yes --> PASS["PASS (1)"]
    SBH -- No --> SBQ["Query /dns-query (cache-only or async full hash)"]
    SBQ -- "1 / miss / err 3" --> PASS
    SBQ -- "2 (blocked)" --> SBBLK["Warning HTML page (flag 8)"]
    SBQ -- "4 (pending)" --> SBWAIT["Wait async callback -> fail-open on err 3"]
    SB -- No --> PASS

    RESP["HTTP Response"] --> RST["Stealth Response: clamp 1p cookies; if 3p clamp 3p cookies + strip ETag"]
```

#### 3.1 Key Algorithms (Language-Agnostic Pseudocode)

```text
function stealth_process_request(cfg, req):
    if not cfg.enabled or not stealth_should_be_applied(cfg, req):
        return PASS_THROUGH
    if cfg.hideIp and opt_allowed(req, 5):
        ip = cfg.customIp if cfg.customIp != "" else "208.54.104.184"
        set_header(req, "X-Forwarded-For", ip)
        set_header(req, "X-Real-Ip", ip)
        record_asmo(req, ASMO_HIDE_IP)
    if cfg.hideUserAgent and opt_allowed(req, 9):
        spoofed = generate_ua(cfg, req.headers["User-Agent"])
        ch = parse_ch_ua(spoofed)
        for h in SEC_CH_UA_10_HEADERS:
            if h in req.headers:
                remove_header(req, h)
                if ch.non_empty: set_ch_header(req, h, ch)
        set_header(req, "User-Agent", spoofed)
        record_asmo(req, ASMO_HIDE_USER_AGENT)
    if cfg.sendDoNotTrackSignals and opt_allowed(req, 4):
        if not is_dnt_suppressed_ua(req.headers["User-Agent"]):
            set_header(req, "DNT", "1")
        set_header(req, "Sec-GPC", "1")
        record_asmo(req, ASMO_SEND_DO_NOT_TRACK_SIGNALS)
    if cfg.blockFirstPartyCookies and not req.is_third_party and opt_allowed(req, 0):
        clamp_request_cookies(req, cfg.blockFirstPartyCookiesMin)
        record_asmo(req, ASMO_BLOCK_FIRST_PARTY_COOKIES); record_mmr(req, 4)
    if cfg.removeXClientDataHeader and opt_allowed(req, 3):
        remove_header(req, "X-Client-Data"); record_asmo(req, ASMO_REMOVE_XCLIENT_DATA_HEADER)
    if should_hide_referrer(req, req.is_third_party, cfg) and opt_allowed(req, 8):
        set_header(req, "referer", generate_referrer(cfg, req.url))
        record_asmo(req, ASMO_HIDE_REFERRER)
    if req.is_third_party:
        if cfg.blockThirdPartyCookies and not is_3p_cookie_exempt(req) and opt_allowed(req, 1):
            clamp_request_cookies(req, cfg.blockThirdPartyCookiesMin)
            record_asmo(req, ASMO_BLOCK_THIRD_PARTY_COOKIES); record_mmr(req, 4)
        if cfg.disableThirdPartyCache and opt_allowed(req, 2):
            remove_header(req, "If-None-Match"); record_asmo(req, ASMO_DISABLE_THIRD_PARTY_CACHE)
        if cfg.blockThirdPartyAuthorization and opt_allowed(req, 6):
            remove_header(req, "Authorization"); record_asmo(req, ASMO_BLOCK_THIRD_PARTY_AUTHORIZATION)

function safebrowsing_check(host, cache_only):
    if host == sb_browsing_security_domain: return PASS (1)
    res = query_dns_api(sb_browsing_security_domain, "/dns-query", host, cache_only)
    if res.code == 1 or res.code == 3: return PASS (1)   // fail-open on error 3
    if res.code == 2: return BLOCKED (2)
    if res.code == 0 and cache_only: return PASS (1)
    return PENDING (4)
```

#### 3.2 Thread Safety, Locking & Lifetime
- `stealth_get_script_query` initializes static default `"stealth=1"` string once via MSVC thread-safe guard (`_Init_thread_header`).
- SafeBrowsing and Parental Control async handlers consume/release `shared_ptr`/ref-counted callback contexts atomically (`LOCK XADD -1`) and invoke the proxy continuation exactly once.
- Per-request `StealthmodeFilter`, `SafebrowsingFilter`, and `AGFilterParentalControl` callbacks mutate only the owned request/response headers and metadata flags.

---

### 4. Edge Cases, Workarounds & Failure Modes

| Condition / Failure | Observed Handling / Fallback | Impact if Omitted |
|---|---|---|
| Empty `CustomIp` with `hideIp` enabled | Falls back to hardcoded `"208.54.104.184"` | Emits blank `X-Forwarded-For` / `X-Real-Ip` |
| `hideUserAgent` without stripping `Sec-Ch-Ua*` | Strips all `10` Client Hints headers and replaces if parsed | Sites detect OS/browser mismatch via Client Hints |
| UA triggers `stealth_is_dnt_suppressed_ua` | Skips `DNT: 1` while still sending `Sec-GPC: 1` | Compatibility issues on flagged UAs |
| `stealth_get_script_query` has no active script option | Rewrites trailing `'1'` → `'0'` (`stealth=0`) | Injects unnecessary stealth script logic |
| SafeBrowsing API returns error `3` | Logs `"Request failed, returning PASS"` (fail-open) | Outage of SafeBrowsing service blocks all web browsing |
| SafeBrowsing checks its own lookup domain | Skips self-check immediately (`PASS (1)`) | Infinite lookup loop / deadlock |
| `safebrowsing_check_script_request` missing/empty `u` param | Logs & returns `PASS (1)` immediately | Crash or spurious block page |
| Executable extension blocklist `.src` typo | AdGuard checks `.src` instead of `.scr` | Clean-room impl should include `.scr` intentionally |
| Parental Control disabled mid-flight before async DNS callback | Logs `"Parental control filter was disabled"`, passes request | Blocks navigation after user turns feature off |

---

### 5. Clean-Room Open-Source Design Spec

- **Module Boundaries:**
  1. `stealth_headers`: request/response header mutator implementing `hideIp` (configurable IP), `hideUserAgent` + 10-header `Sec-Ch-Ua*` sync, `DNT`/`Sec-GPC`, `X-Client-Data`, `Referer`, 1p/3p cookie TTL clamping, 3p `If-None-Match`/`ETag` stripping, and 3p `Authorization` stripping.
  2. `stealth_script_params`: emits compact query tokens (`stealth=0|1`, `st-ua`, `st-ch-*`, `st-wrtc`, `st-push`, `st-loc`, `st-flash`, `st-java`, `st-ref`, `st-dnt`, `st-1pcttl`).
  3. `parental_control`: host whitelist > blacklist > adult-site DNS check (`DCS_BLOCKED`), SafeSearch URL/header rewriter (`9` engines), executable download extension blocker (`.exe`, `.msi`, `.bat`, `.cmd`, `.scr`), and salted password hash check (`argon2id` / `bcrypt`, NOT plaintext compare!).
  4. `safebrowsing_v2`: hash-prefix local cache + DoH `/dns-query` lookup with strict self-domain bypass and fail-open behavior on upstream error.
- **Intentional Redesigns:** Store Parental Control password as salted hash rather than raw byte compare; fix `.src` → `.scr` extension typo; make `CustomIp` default blank/user-chosen instead of hardcoding a public IP (`208.54.104.184`).

---

### 6. Verification Test Vectors & Acceptance Criteria

| # | Input | Expected Output |
|---:|---|---|
| 1 | `hideIp=true`, `CustomIp=""` | Sets `X-Forwarded-For: 208.54.104.184`, `X-Real-Ip: 208.54.104.184`, `ASMO_HIDE_IP (0x8)` |
| 2 | `hideUserAgent=true` on Chrome req w/ `Sec-Ch-Ua-Platform` | Strips all present headers from the `10`-entry `Sec-Ch-Ua*` table; sets `User-Agent` & `ASMO_HIDE_USER_AGENT (0x10)` |
| 3 | `sendDoNotTrackSignals=true` (standard UA) | Injects `DNT: 1` and `Sec-GPC: 1`, `ASMO_SEND_DO_NOT_TRACK_SIGNALS (0x20)` |
| 4 | `disableThirdPartyCache=true` on 3p req/resp | Removes `If-None-Match` (req) and `ETag` (resp); `ASMO_DISABLE_THIRD_PARTY_CACHE (0x80)` |
| 5 | `disableThirdPartyCache=true` on 1p req/resp | Headers untouched |
| 6 | `stealth_get_script_query` with `enabled=true`, no script flags matched | Returns `"stealth=0"` |
| 7 | `blockFirstPartyCookiesMin=60` with `blockFirstPartyCookies=true` | Appends `st-1pcttl=60` and sets `ASMO_BLOCK_FIRST_PARTY_COOKIES (0x2)` |
| 8 | Parental whitelist & blacklist both contain `example.com` | Whitelist wins (`PASS`) |
| 9 | SafeSearch on `https://www.google.com/search?q=cat` | Appends `safe=active` |
| 10 | SafeSearch on `https://yandex.ru/search?text=cat` | Adds header `X-Yandex-Family-Search: yes` |
| 11 | SafeBrowsing API returns error `3` | Fails open (`PASS = 1`), logs `"Request failed, returning PASS"` |
| 12 | SafeBrowsing check on `sb_browsing_security_domain` | Self-check skipped immediately (`PASS = 1`) |

**Checklist:**
- [ ] All `15` `AppliedStealthmodeOption` flags (`0x1..0x4000`) accounted for.
- [ ] All `10` `Sec-Ch-Ua*` headers stripped/replaced when `hideUserAgent` active.
- [ ] SafeBrowsing fails open on upstream error (`3`) and skips self-domain.
- [ ] Parental Control checks whitelist before blacklist before adult DNS.

---

### 7. UI / AI Studio Contract

| Key / Control | Type | Default | Valid Range / Enum | Notes / Error States |
|---|---|---|---|---|
| `stealth.enabled` | `bool` | `false` | `true` / `false` | Master toggle |
| `stealth.applied_options` | bitmask | `0` | `AppliedStealthmodeOption (0..0x4000)` | Filtering Log badges |
| `stealth.block_1p_cookies_min` | `int32` | `0` | `>= 0` | Emitted as `st-1pcttl` |
| `stealth.block_3p_cookies_min` | `int32` | `0` | `>= 0` | Applied on 3p requests/responses |
| `stealth.custom_ip` | `string` | `""` | IPv4/IPv6 | AdGuard falls back to `208.54.104.184` when empty |
| `stealth.custom_ua` | `string` | `""` | string | Non-empty also emits `st-ch-*` |
| `stealth.custom_referrer` | `string` | `""` | URL string | Used for `referer` & `st-ref` |
| `parental.enabled` | `bool` | `false` | `true` / `false` | Gates SafeSearch, exe block, adult check |
| `parental.safe_search` | `bool` | `false` | `true` / `false` | `9` search engines |
| `parental.block_executables` | `bool` | `false` | `true` / `false` | `.exe`, `.msi`, `.bat`, `.cmd`, `.scr` (`.src` in AdGuard) |
| `parental.block_adult` | `bool` | `false` | `true` / `false` | DNS `DCS_* (0..3)` |
| `parental.executed_actions` | bitmask | `0` | `EPCA_* (0..8)` | Filtering Log badges |
| `safebrowsing.enabled` | `bool` | `false` | `true` / `false` | Fail-open phishing/malware check |

---

### 8. Open Questions, Known Gaps & Hand-Off Notes

- **Verified — All `11` SafeSearch Patterns Across `9` Engines:** All parameter keys & values directly verified from x64 `.text` RIP-relative `LEA`/register moves (`0x180088d3e..0x180089394`), including correcting `yandex`/`ya.ru` video `family=1` and resolving `yahoo` (`vm=r`), `rambler` (`adult=family`), `ask` (`adt=0`), and `duckduckgo` (`kp=1`).
- **Verified — `adg_safebrowsing_update` (`0x180243cc0`) & `adg_safebrowsing_process_http_response` (`0x180243b80`):** Loops calling caller HTTP callback `(*param_1)(userCtx, req, &body, &resp)` → processes response codes: `-5` (done/unchanged), `-3` (error; if `*err == 1` resets DB), `-2` (continue to next chained request), `-1` (success — sets `*updated = 1`, commits & saves DB via `ag_safebrowsing_maintenance`), logs `"{}: Done, next: {} s"`. *(Exact hash-prefix wire format lives inside the Rust/C helper `0x18003e370` — `UNVERIFIED`.)*
- **Verified — Block/Warning Pages & Adult Check (`0x1801cbd70`, `0x1801cdcf0`, `0x1801bd880`):**
  - `parental_build_block_response`: when `(*flags & 2) != 0` (image subresource), returns HTTP **`200 OK`**, `Content-Type: image/png`, `Connection: close`, template ID `4`; otherwise delegates to HTML block page helper (`0x1801cb7a0`).
  - `safebrowsing_build_warning_response`: returns HTTP **`200 OK`**, `Content-Type: text/html; charset=utf-8`, `Connection: keep-alive`, template ID `2`, sets flag `0xc`, populates **`8`** key-value slots (stride `0x48`) incl. `sendAnonymousStatistics = "true"|"false"`.
  - `parental_check_adult_domain`: single-in-flight (`*(ctx + 0x30) != 0` returns `5` logging `"some other request for parental api"`); dispatches async `"/dns-query"` returning `4` (pending) or `5` (cache hit `"found {} in cache: OK"`).
- **Verified — Stealth Cookie Clamping & DNT-Suppressed UA (`0x1801d6720`, `0x1801d6890`, `0x1801e0970`):**
  - `stealth_clamp_request_cookies`: when `param_3 == 0`, logs & removes all `"Cookie"` headers (returns `1`; else `0`).
  - `stealth_clamp_response_cookies`: inspects `"Set-Cookie"` headers, checks party flag if opt `5` active, rewrites/removes via `0x1801d1230`, and updates headers only when at least one cookie changed.
  - `stealth_is_dnt_suppressed_ua`: scans `3` compiled UA regex entries (`0x1809902d0..0x180990378`, stride `0x38` B) extracting integer version capture groups (`<= 65535`), then falls back to substring **`"Trident/"`** (len `8`, returning `3` vs `4`).
- **Out of Scope:** `AGProxySafebrowsingConfig.sendAnonymousStatistics` telemetry upload protocol.

---

## Micro-Phase `4.6` — Userscripts Engine (`uscr_*`, `GM_*` SQLite) & In-Proxy Local API (`AGLocalApiServer`)
- **Status:** `[x] Verified` | **Depth:** `Spec Ready`
- **Targets:**
  - `x64\AdguardCore.dll` — SHA-256: `46326C682C582DB162B452774FC226DABDC0218161A7270B40192A00096FA3AC`
  - `Adguard.Core.dll` — SHA-256: `960158CE18DEE30FA6EDA4621F3B607E7E8644D55DA1493531E6305AD94CCD3F`

### 1. Observed Anchors & Symbol Map

Every native symbol referenced by this micro-phase is mapped below. All remaining sections use semantic names (with raw VAs only once where helpful).

| Ghidra Symbol | Suggested Semantic Name | Binary | Signature / Purpose | Verification Source |
|---|---|---|---|---|
| `FUN_180087b00` | `init_browser_api_route_table` | `AdguardCore.dll` | Static initializer populating `15`-entry `AGBrowserApi` route → handler map | Decompile + PE bytes |
| `FUN_180087f60` | `init_browser_api_public_routes` | `AdguardCore.dll` | Static initializer populating `6`-entry unauthenticated/public route set | Decompile + PE bytes |
| `FUN_180088270` | `init_browser_api_grant_map` | `AdguardCore.dll` | Static initializer populating `12`-entry route → required `@grant` map | Decompile + PE bytes |
| `FUN_180088570` | `init_browser_api_logger` | `AdguardCore.dll` | Registers `"AGBrowserApi"` logger instance | Decompile |
| `FUN_180087870` | `init_gm_logger` | `AdguardCore.dll` | Registers `"AGGm"` logger instance | Decompile |
| `FUN_18016ed60` | `gm_db_bind_text` | `AdguardCore.dll` | Binds array of `ffstr` text params (`1`-indexed) to SQLite3 statement, logs errors | Decompile |
| `FUN_18016ef40` | `gm_db_init` | `AdguardCore.dll` | Creates `gm_values` table & prepares all `7` SQLite3 statements into `0x48`-byte handle struct | Decompile + PE bytes |
| `FUN_1801989b0` | `browser_api_cors_preflight` | `AdguardCore.dll` | Echoes `Origin`, `Access-Control-Request-Headers`, `Access-Control-Request-Method` CORS preflight headers | Decompile |
| `FUN_180198f10` | `browser_api_add_to_allowlist` | `AdguardCore.dll` | Validates `url` & `ruleText` query params on `add-to-allowlist` route | Decompile + PE bytes |
| `FUN_180199480` | `browser_api_authorize_userscript` | `AdguardCore.dll` | Verifies userscript command authorization using token query params (`ust` + token slice) | Decompile |
| `FUN_1801998b0` | `browser_api_check_lifetime_token` | `AdguardCore.dll` | Compares `ltt` query parameter against configured global lifetime token (`_DAT_1809506d0`) | Decompile |
| `FUN_180199950` | `browser_api_check_password` | `AdguardCore.dll` | Calls `parental_check_password`; on success emits `X-Set-Cookie` + `Access-Control-Expose-Headers: X-Set-Cookie` + `"True"`, else `"False"` | Decompile + PE bytes |
| `FUN_18019a070` | `browser_api_dispatch_request` | `AdguardCore.dll` | Checks `init_browser_api_public_routes`; routes public directly, else gates via token/auth check | Decompile |
| `FUN_18019cbb0` | `browser_api_gm_xmlhttprequest` | `AdguardCore.dll` | Validates `unique_name`, `GM_xmlhttpRequest` grant, `@connect` host, method (default `"GET"`), Basic auth, `User-Agent`, timeout `60 s` (`0x3c`) | Decompile + PE bytes |
| `FUN_180199230` | `userscript_verify_hmac_token` | `AdguardCore.dll` | Verifies HMAC-SHA256 userscript token (`TOKEN_MAC_SIZE`) | Decompile (caller) |
| `FUN_1801b04c0` | `userscript_decode_require` | `AdguardCore.dll` | Base64-decodes `@require` payload and appends trailing `\n` | Decompile |
| `FUN_1801b07d0` | `userscript_select_meta_array` | `AdguardCore.dll` | Dispatches JSON meta array key (`match`/`include`/`exclude`/`grant`/`connect`) to struct vector offsets (`+0xe0..+0x140`) | Decompile + PE bytes |
| `FUN_1801b23d0` | `userscript_convert_userstyle` | `AdguardCore.dll` | Wraps parsed UserStyle CSS as `'use strict'; GM_addStyle({});`, converts match patterns (`*://{}/*`, `{}*`, `/{}/`) | Decompile + PE bytes |
| `FUN_1801b2f20` | `userscript_find_scripts` | `AdguardCore.dll` | Filters scripts (`bit 3` disabled): matches `@include` OR `@match`, vetoes on `@exclude`; ORs `bit 2` (`unsafe_csp_required`) | Decompile |
| `FUN_1801b33b0` | `userscript_parse_url_parts` | `AdguardCore.dll` | Splits scheme (`://`), strips userinfo (`@`), slices host up to `:` or `/` | Decompile |
| `FUN_1801b36b0` | `userscript_is_connect_allowed` | `AdguardCore.dll` | Checks `@connect` list (`*`, `self`, `host:<ip/domain>` subdomain suffix) and IP literal matching | Decompile |
| `FUN_1801b3a80` | `userscript_context_init` | `AdguardCore.dll` | Allocates `0x40`-byte `AGUserscript` context (`0x208`-byte list nodes), locates template placeholder, loads scripts/styles | Decompile |
| `FUN_1801b3540` | `userscript_has_grant` | `AdguardCore.dll` | Checks whether loaded userscript metadata contains named `@grant` | Decompile (caller) |
| `FUN_1801b5c20` | `userscript_exists` | `AdguardCore.dll` | Checks whether `unique_name` exists in loaded userscript list | Decompile (caller) |
| `FUN_1801caf40` | `parental_check_password` | `AdguardCore.dll` | Parental Control password matcher invoked by `check-password` (see `4.5`) | Decompile (caller) |
| `_DAT_1809506d0` | `browser_api_lifetime_token` | `AdguardCore.dll` | Global lifetime token string compared against `ltt` query parameter | Decompile |
| `FUN_1801a5070` / `FUN_18019edf0` / `FUN_18019f2e0` / `FUN_18019f530` | `route_sfbr_tmp_exception` / `route_content_script` / `route_sfbr_script` / `route_user_script` | `AdguardCore.dll` | Public route handlers registered in `init_browser_api_route_table` (bodies `UNVERIFIED`) | Registration table |
| `FUN_18019a9f0` / `FUN_18019be80` / `FUN_18019c3f0` / `FUN_18019bc20` / `FUN_18019af50` | `route_add` / `route_notblock` / `route_remove` / `route_is_filtered` / `route_change_filtering_state` | `AdguardCore.dll` | Authenticated filtering-control handlers (bodies `UNVERIFIED`) | Registration table |
| `FUN_18019bac0` / `FUN_18019b7a0` / `FUN_18019b4c0` / `FUN_18019c8e0` | `route_gm_xhr` / `route_gm_set_value` / `route_gm_delete_value` / `route_send_abuse` | `AdguardCore.dll` | Authenticated GM/abuse handlers (bodies `UNVERIFIED`) | Registration table |

**Native Exported Entry Points (`AdguardCore.dll`, `17` total):**
- **Userscript Parser (`10`):** `uscr_check_update`, `uscr_create`, `uscr_free`, `uscr_init`, `uscr_make_meta_json`, `uscr_metajs_url`, `uscr_process_data`, `uscr_reset`, `uscr_set_http_download`, `uscr_url_parse`.
- **GM Storage (`6`):** `AGCApiGMDeleteValue`, `AGCApiGMDeleteValues`, `AGCApiGMGetValue`, `AGCApiGMGetValues`, `AGCApiGMListUserscripts`, `AGCApiGMSetValue`.
- **Local API Redirect Hook (`1`):** `AGNFHandlerSetLocalApiRedirected`.

---

### 2. Byte-Level Data Structures, Enums & Wire/IPC Contracts

#### 2.1 `gm_values` SQLite Schema (`0x1805e6330`, VERBATIM) & Prepared Statements (`7` total)

```sql
CREATE TABLE IF NOT EXISTS gm_values (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name VARCHAR(255),
  key VARCHAR(255),
  val TEXT
);
```

| # | Slot (`0x48` B handle) | Exact SQL Statement |
|---:|---|---|
| `1` | `+0x10` | `SELECT DISTINCT name FROM gm_values  ;` |
| `2` | `+0x18` | `INSERT OR REPLACE INTO gm_values (id, name, key, val) VALUES  ((SELECT id FROM gm_values WHERE name = ? AND key = ?), ?, ?, ?  );` |
| `3` | `+0x20` | `DELETE FROM gm_values WHERE id IN (  (SELECT id FROM gm_values WHERE name = ? AND key = ?)  );` |
| `4` | `+0x28` | `DELETE FROM gm_values WHERE name = ?  ;` |
| `5` | `+0x30` | `SELECT val FROM gm_values WHERE name = ? AND key = ?  ;` |
| `6` | `+0x38` | `SELECT key FROM gm_values WHERE name = ?  ;` |
| `7` | `+0x40` | `SELECT key, val FROM gm_values WHERE name = ?  ;` |

#### 2.2 `AGBGMResult`, `AGBrowserApiRequestResult` & `BrowserApiRequestType` (`Adguard.Core.dll`)

| Enum | Value | Name |
|---|---:|---|
| `AGBGMResult` | `0` | `OK` |
| `AGBGMResult` | `1` | `EMPTY_NAME_OR_KEY` |
| `AGBGMResult` | `2` | `NO_KEY_IN_DB` |
| `AGBGMResult` | `3` | `GRANTS_ERROR` |
| `AGBGMResult` | `4` | `OTHER_ERROR` |
| `AGBrowserApiRequestResult` | `0` | `BARR_OK` |
| `AGBrowserApiRequestResult` | `1` | `BARR_ERROR` |
| `AGBrowserApiRequestResult` | `2` | `BARR_ERROR_GRANTS_HOST` |
| `BrowserApiRequestType` | `0..6` | `Unknown (0)`, `AddRule (1)`, `RemoveRule (2)`, `ChangeFilteringState (3)`, `SetGmValue (4)`, `DeleteGmValue (5)`, `SendAbuse (6)` |

**`AGBrowserApiRequestEvent` (`ValueType`, `Adguard.Core.dll`):** `isWebSocket (Boolean)`, `type (IntPtr)`, `pParameters (IntPtr)`, `nParams (UInt32)`, `result (AGBrowserApiRequestResult)`, `RuleText (IntPtr)`, `remoteBytesSent (UInt32)`, `remoteBytesReceived (UInt32)`.
**`AGBrowserApiRequestInfoParam`:** `Name (IntPtr)`, `Value (IntPtr)`.
**`AGPSCProxyUserScriptConfig`:** `metaData (ag_buffer)`, `userjsData (ag_buffer)`.

#### 2.3 `AGBrowserApi` Route Dispatch Table (`15` routes), Public Set (`6`) & Grant Map (`12`)

**API Base Path:** `"/adguard-ajax-api/api"` (`0x1805e99c8`). Auxiliary Local API endpoints: `"/cert"`, `"/cert.cer"`, `"/ts"` (`0x1805e9100..0x1805e9114`).

| # | Route Name | Auth Required? | Required `@grant` (`init_browser_api_grant_map`) | Handler Role |
|---:|---|---|---|---|
| `1` | `sfbr-tmp-exception` | Public (`6`) | — | Adds temporary SafeBrowsing bypass |
| `2` | `sfbr-script` | Public (`6`) | — | SafeBrowsing bypass/check script |
| `3` | `content-script` | Public (`6`) | — | Serves `content-script v3.3.2` + CSS/scriptlets (see `4.3`) |
| `4` | `user-script` | Public (`6`) | — | Serves wrapped userscripts (`userscript-transformer v2.2.3`) |
| `5` | `check-password` | Public (`6`) | — | Verifies Parental Control password (`domain`, `password` → `X-Set-Cookie`) |
| `6` | `add-to-allowlist` | Public (`6`) | — | Validates `url` & `ruleText`, adds allowlist entry |
| `7` | `add` | Token | `ADG_addRule` | Adds user filter rule |
| `8` | `remove` | Token | `ADG_removeRule` | Removes user filter rule |
| `9` | `notblock` | Token | `ADG_temporaryDontBlock` | Temporary site unblock |
| `10` | `is-filtered` | Token | `ADG_isFiltered` | Checks filtering status |
| `11` | `change-filtering-state` | Token | `ADG_changeFilteringState` | Toggles filtering state |
| `12` | `send-abuse` | Token | `ADG_sendAbuse` | Submits site issue report |
| `13` | `gm-set-value` | Token | `GM_setValue` | Writes `gm_values` row |
| `14` | `gm-delete-value` | Token | `GM_deleteValue` | Deletes `gm_values` row |
| `15` | `gm-xml-http-request` | Token | `GM_xmlhttpRequest` | Proxied cross-origin XHR (`GXS_*`) |
| *(WS/grant map)* | `gm-get-value` | Token | `GM_getValue` | Reads `gm_values` value |
| *(WS/grant map)* | `gm-list-value` | Token | `GM_listValues` | Lists `gm_values` keys |
| *(WS/grant map)* | `ping` | Token | `""` *(none)* | WebSocket keepalive (`pong`) |

**Query Parameters Observed:** `url`, `type`, `sn` (script name), `ltt` (lifetime token), `ust` (userscript token), `unique_name`, `method`, `user`, `password`, `headers`, `data`, `domain`, `ruleText`.

#### 2.4 `GM_xmlhttpRequest` State Machine (`GXS_*`), Forbidden Headers & CORS Stripping

- **States (`0x1805e8de0..0x1805e8e38`, `5` total):** `GXS_IDLE`, `GXS_SEND_AUTH_REQ`, `GXS_RECV_AUTH_RESP`, `GXS_SEND_XHR_REQ`, `GXS_RECV_XHR_RESP`.
- **Forbidden Request Header Names (`0x1805e9128..0x1805e9190`, `10` exact names):** `Accept-Charset`, `Access-Control-Request-Headers`, `Cookie2`, `Date`, `DNT`, `Expect`, `Keep-Alive`, `TE`, `Trailer`, `Via`.
- **Forbidden Request Header Prefixes (`2`):** `Proxy-*`, `Sec-*`.
- **Stripped Response CORS Headers (`0x1805e97e0..0x1805e9880`, `6` total):** `Access-Control-Allow-Origin`, `Access-Control-Allow-Credentials`, `Access-Control-Allow-Headers`, `Access-Control-Allow-Methods`, `Access-Control-Max-Age`, `Access-Control-Expose-Headers`.
- **Redirect Passthrough Headers:** `X-Adguard-Redirect-Status`, `X-Adguard-Location` (mapped from `Location`).
- **Default Request Values:** `method = "GET"`, timeout = **`60 s`** (`0x3c`), `Authorization: Basic base64(user:password)` when `user` present, proxy `User-Agent` inherited if omitted.

#### 2.5 Userscript Metadata Directives (`28` total), Sandbox Wrapper & Template Placeholders

**Supported `@` Directives (`0x1806d58a0..0x1806d5a10`, `28` exact tags):**
`@name`, `@namespace`, `@description`, `@version`, `@match`, `@include`, `@exclude`, `@grant`, `@connect`, `@require`, `@resource`, `@downloadURL`, `@updateURL`, `@supportURL`, `@homepageURL`, `@homepage`, `@website`, `@source`, `@run-at`, `@noframes`, `@icon`, `@iconURL`, `@defaulticon`, `@icon64`, `@icon64URL`, `@preprocessor`, `@var`, `@advanced`.

**`userscript-transformer v2.2.3` Placeholders (`6`):** `$_webSocketDomain_`, `$_xhrDomain_`, `$_authToken_`, `$_leftToken_`, `$_rightToken_`, `$_userscripts_` (plus body slot `$_userscript_content_`).

**Sandbox Execution Contract (`0x1806d003e`):**
- Executes inside `with(gmApi.sandbox){(function(userscript){"use strict";userscript.call(gmApi.sandbox,gmApi.getStaticVars(),gmApi.getDynamicVars(),undefined)})(...)}`.
- Static vars: `GM`, `GM_info`, `createObjectIn`, `exportFunction`, `cloneInto`, `adguardSettings`/`AdguardSettings`, `ADG_addRule`, `ADG_removeRule`, `ADG_isFiltered`, `ADG_changeFilteringState`, `ADG_temporaryDontBlock`, `ADG_sendAbuse`, `ADG_TrustedType`, `ADG_policyApi`.
- Dynamic vars (injected if granted): `unsafeWindow`, `GM_getValue`, `GM_setValue`, `GM_deleteValue`, `GM_listValues`, `GM_getResourceURL`, `GM_getResourceText`, `GM_xmlhttpRequest`, `GM_addStyle`, `GM_openInTab`, `GM_setClipboard`, `GM_log`, `GM_registerMenuCommand`, `GM_addElement`.
- GM4 promise aliases supported: `GM.setValue`, `GM.getValue`, `GM.deleteValue`, `GM.listValues`, `GM.xmlHttpRequest`, `GM.addElement`.
- Notable `scriptInfo` JSON typo in binary: `"decription"` (`0x1806d0998`).

#### 2.6 `AGWebSocketHandler` JSON Envelope (`0x1806d5568..0x1806d5658`)
- **Fields:** `action`, `actionId`, `token`, `synchronous`, `payload`.
- **Special responses:** `pong`, `keys` (`gm-list-value`), `js_add_close`, `js_notblock_close`, `js_remove_close`, `js_change_filtering_state_close`.

#### 2.7 `GMStorage` Managed API (`Adguard.Core.Userscripts.GMStorage`, `7` static methods)
`GetUserscriptGmProperty(name, key)`, `SetUserscriptGmProperty(name, key, val)`, `DeleteUserscriptGmProperty(name, key)`, `DeleteAllUserscriptGmProperties(name)`, `GetUserscripts()`, `GetGmProperties(name)`, `DeleteAllUserscriptsGmProperties()`.

---

### 3. Control Flow, State Machine & Diagrams

```mermaid
flowchart TD
    B["Browser Request to Local Injection Host"] --> S{"AGLocalApiServer (libevent HTTP/WS)"}
    S -- "/cert or /cert.cer" --> CERT["Serve Root CA Certificate"]
    S -- "/ts" --> TS["Serve SW Restart Timestamp (4.4)"]
    S -- "/adguard-ajax-api/api" --> PUB{"Route in 6-entry Public Set?"}
    PUB -- Yes --> PR["sfbr-tmp-exception / sfbr-script / content-script / user-script / check-password / add-to-allowlist"]
    PUB -- No --> AUTH["Check ltt lifetime token + ust HMAC-SHA256 token"]
    AUTH -- Fail --> REJ["Reject: invalid token / unauthorized command"]
    AUTH -- Pass --> GRANT["Check 12-entry Route -> @grant Map"]
    GRANT -- "GM_set/get/delete/list" --> DB[("SQLite gm_values (id, name, key, val)")]
    GRANT -- "GM_xmlhttpRequest" --> CONN{"@connect allows target host?"}
    CONN -- No --> BARR["BARR_ERROR_GRANTS_HOST (2)"]
    CONN -- Yes --> GXS["GXS_IDLE -> AUTH_REQ/RESP -> XHR_REQ/RESP (60s timeout, strip 10+2 req / 6 CORS resp headers)"]
    GRANT -- "ADG_*" --> FAPI["Filtering Action Callback (add/remove/notblock/is-filtered/state/abuse)"]

    S -- "WebSocket JSON" --> WS["AGWebSocketHandler: {action, actionId, token, synchronous, payload}"]
    WS --> AUTH
```

#### 3.1 Key Algorithms (Language-Agnostic Pseudocode)

```text
function is_connect_allowed(script_meta, target_host, page_host):
    is_ip = try_parse_ip(target_host)
    if not is_ip and not is_valid_domain_class(target_host): return false
    for entry in script_meta.connect_list:
        if entry == "*": return true
        if entry == "self":
            if same_ip_or_exact_domain(target_host, page_host): return true
        else if entry.starts_with("host:"):
            if exact_match_host_or_ip(target_host, entry[5..]): return true
        else if is_ip:
            if try_parse_ip(entry) == is_ip: return true
        else:
            if target_host == entry: return true
            if target_host.ends_with("." + entry): return true
    return false

function find_matching_userscripts(scripts, url):
    matched = []; needs_unsafe_csp = false
    for s in scripts:
        if (s.flags & 0x08) != 0: continue                  // disabled
        ok = any(match_glob(p, url) for p in s.includes)
          or any(match_pattern(p, url) for p in s.matches)
        if not ok: continue
        if any(match_glob(p, url) for p in s.excludes): continue
        matched.append(s.name)
        if (s.flags & 0x04) != 0: needs_unsafe_csp = true   // unsafe_csp_required
    return (matched, needs_unsafe_csp)
```

#### 3.2 Thread Safety, Locking & Lifetime
- `AGLocalApiServer` runs on the libevent event loop; async browser API jobs carry cancellation handles invoked on connection teardown (`cancelling async browser API job`) to prevent use-after-free.
- `gm_db_init` prepares `7` global SQLite3 statements once inside the `0x48`-byte handle struct; `GMStorage` operations execute against that connection.
- Userscript `authToken` is generated with OpenSSL `RAND_bytes` and validated via `HMAC(EVP_sha256(), ...)` (`TOKEN_MAC_SIZE`).
- Connection objects are pooled and reused across keepalive requests (`Reusing connection`).

---

### 4. Edge Cases, Workarounds & Failure Modes

| Condition / Failure | Observed Handling / Fallback | Impact if Omitted |
|---|---|---|
| Missing `unique_name` or ungranted `GM_xmlhttpRequest` | Returns `"unknown userscript name"` or `"userscript isn't allowed to execute 'GM_xmlhttpRequest'"` | Privilege escalation from page JS or ungranted script |
| Target host not permitted by `@connect` | Returns `"userscript isn't allowed to access the specified host"` (`BARR_ERROR_GRANTS_HOST = 2`) | Arbitrary SSRF / cross-origin exfiltration |
| Forbidden XHR header (`10` names + `Proxy-*`, `Sec-*`) | Logged & stripped (`"header '{}' was removed from xhr as it's forbidden"`) | Request smuggling / browser-reserved header spoofing |
| Upstream XHR returns `3xx` redirect | Rewritten into `X-Adguard-Redirect-Status` + `X-Adguard-Location` | Browser auto-follows or blocks cross-origin redirect |
| Corrupt Base64 in `@require` | Logged (`base64_decode() error`), skips appending broken bytes | Corrupts entire injected userscript bundle |
| UserStyle parsed with CSS syntax errors | Logs exact line, column, and caret (`{:{}s}^`) | Silently drops broken style |
| Invalid `ltt` lifetime token or bad `Referer` | Rejected (`invalid lifetime token` / `invalid referer`) | CSRF against local API server from arbitrary web pages |
| Client disconnects mid-async browser API call | `AGLocalApiServer.Connection` cancels pending job before freeing | Crash / dangling callback pointer |
| Non-ASCII or duplicate key in `gm_values` | `INSERT OR REPLACE` preserves row `id` via subquery | Duplicate `(name, key)` rows causing inconsistent reads |

---

### 5. Clean-Room Open-Source Design Spec

- **Module Boundaries:**
  1. `local_api_server`: loopback HTTP + WebSocket listener (`hyper`/`axum`/`tokio-tungstenite`) exposing `/cert`, `/cert.cer`, `/ts`, and `/adguard-ajax-api/api`, enforcing `ltt` lifetime tokens + per-script HMAC-SHA256 `ust` tokens and strict `Origin`/`Referer` checks.
  2. `browser_api_router`: separates the `6` public routes from the `12` grant-gated routes (`ADG_*`, `GM_*`, `ping`); handles CORS preflight and `check-password`.
  3. `gm_storage`: SQLite store with unique index `UNIQUE(name, key)` (improvement over AdGuard's subquery-based `INSERT OR REPLACE`) exposing `get`/`set`/`delete`/`delete_all`/`list_keys`/`list_scripts`.
  4. `gm_xhr_proxy`: async HTTP client implementing `GXS_*` 5-state machine with `@connect` enforcement (`*`, `self`, `host:`, subdomain suffix, IP literal), `60 s` timeout, forbidden header stripping (`10` names + `Proxy-`, `Sec-`), and CORS response header stripping (`6` names).
  5. `userscript_engine`: parses the `28` `@` directives, compiles `@match`/`@include`/`@exclude` with `@exclude` veto, converts CSS UserStyles to `GM_addStyle`, decodes `@require`, and executes inside an isolated JS wrapper with GM3 + GM4 promise APIs.
- **Intentional Redesigns:** Add `UNIQUE(name, key)` constraint on `gm_values`; fix `"decription"` → `"description"` typo in `scriptInfo` JSON; drop IE-specific fallback branches.

---

### 6. Verification Test Vectors & Acceptance Criteria

| # | Input | Expected Output |
|---:|---|---|
| 1 | Request to `/adguard-ajax-api/api?type=add` with missing/invalid `ltt` | Rejected (`invalid lifetime token`) |
| 2 | Request to `/adguard-ajax-api/api?type=content-script` without `ust` | Allowed (in `6`-entry public route set) |
| 3 | `gm-xml-http-request` with `unique_name="missing"` | Error `"unknown userscript name"` |
| 4 | `gm-xml-http-request` from script lacking `@grant GM_xmlhttpRequest` | Error `"userscript isn't allowed to execute 'GM_xmlhttpRequest'"` |
| 5 | `gm-xml-http-request` to `evil.com` with `@connect example.com` | Error `BARR_ERROR_GRANTS_HOST (2)` |
| 6 | `@connect example.com` checked against `sub.example.com` | Allowed (dot-prefixed suffix match) |
| 7 | `gm-xml-http-request` with header `Sec-Fetch-Mode: cors` | Header stripped (`Sec-` prefix forbidden) |
| 8 | `gm-xml-http-request` with omitted `method` | Defaults to `"GET"`, timeout `60 s` |
| 9 | `GM_setValue("s", "k", "v1")` then `GM_setValue("s", "k", "v2")` | Single row in `gm_values`, `GM_getValue("s", "k")` returns `"v2"` |
| 10 | `GM_deleteValue("s", "k")` then `GM_getValue("s", "k")` | Returns `NO_KEY_IN_DB (2)` |
| 11 | Script matching both `@match *://a.com/*` and `@exclude *://a.com/admin/*` on `/admin/` | Excluded (`@exclude` vetoes `@match`/`@include`) |
| 12 | `check-password` with valid password & `domain=a.com` | Returns `"True"` with `X-Set-Cookie` & `Access-Control-Expose-Headers: X-Set-Cookie` |

**Checklist:**
- [ ] Exact `gm_values` schema (`id`, `name`, `key`, `val`) and `7` operations implemented.
- [ ] All `15` route handlers, `6` public routes, and `12` `@grant` mappings verified.
- [ ] `GXS_*` 5-state machine enforces `@connect`, `10`+`2` forbidden req headers, `6` stripped CORS resp headers.
- [ ] HMAC-SHA256 `ust` token + `ltt` lifetime token enforced on all non-public routes.

---

### 7. UI / AI Studio Contract

| Key / Control | Type | Default | Valid Range / Enum | Notes / Error States |
|---|---|---|---|---|
| `userscripts.items` | array | `[]` | `UserscriptConfiguration[]` | Meta + source + enabled state |
| `userscripts.gm_storage` | KV map | `{}` | `(name, key) -> val` | Backed by `gm_values` SQLite |
| `userscripts.gm_result` | enum | `OK (0)` | `AGBGMResult (0..4)` | Maps DB/grant failures to UI errors |
| `browser_api.request_result` | enum | `BARR_OK (0)` | `0..2` | `OK`, `ERROR`, `ERROR_GRANTS_HOST` |
| `browser_api.request_type` | enum | `Unknown (0)` | `BrowserApiRequestType (0..6)` | Filtering Log event classification |
| `local_api.xhr_timeout_sec` | `uint32` | `60` | `>= 1` | `GM_xmlhttpRequest` timeout |

---

### 8. Open Questions, Known Gaps & Hand-Off Notes

- **Verified — Auth Token Query Parameter Key (`0x1805e90d0`) & Flow (`0x180199480`):** Dereferenced `ffstr { ptr = 0x1805e92d0, len = 11 }` directly from `AdguardCore.dll` `.rdata`: exact key is **`"unique_name"`** (used alongside `"ust"` @ `0x1805e93b4`). `browser_api_authorize_userscript` reads both query params, validates via `0x180199230`, and caches the authorized script name at `ctx + 0x78` (flag `ctx + 0x98`).
- **`UNVERIFIED` — Exact `TOKEN_MAC_SIZE` byte length & `uscr_*` parser internals:** HMAC-SHA256 (`EVP_sha256`) and `RAND_bytes` assertions are verified in `.rdata` (`0x1806d07a0..0x1806d0888`), while the exact truncated MAC byte count and `uscr_check_update` / `uscr_process_data` state machines were not decompiled in this batch.
- **`UNVERIFIED` — Individual route handler bodies (`route_sfbr_tmp_exception`, `route_content_script`, `route_sfbr_script`, `route_user_script`, `route_add`, `route_notblock`, `route_remove`, `route_is_filtered`, `route_change_filtering_state`, `route_gm_xhr`, `route_gm_set_value`, `route_gm_delete_value`, `route_send_abuse`):** Exact registration names, auth tier, and `@grant` bindings are verified verbatim from `init_browser_api_route_table`/`init_browser_api_public_routes`/`init_browser_api_grant_map`; individual handler implementations were not dumped due to the 14-function cap.
- **`UNVERIFIED` — Exact Legacy Assistant userscript JS communication contract:** The bundled userscript runtime JS (`0x1806c6a6e`) is minified and was not beautified/analyzed line-by-line; static/dynamic API globals are fully verified from `userscript-transformer v2.2.3`.
- **Out of Scope:** `send-abuse` remote submission endpoint / telemetry upload payload format.

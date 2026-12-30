# SieveWire — Code Audit & Fix Brief

**Repo:** `github.com/HanzalaBhoraniya/SieveWire` @ `b5935d6` ("refactor: remove unused workspace dependencies and add dry-run modes")
**Scope:** full repo — 10 Rust crates (~13k LOC), Tauri shell, React/TS frontend (~11k LOC), MV3 extension, CI
**Date:** 2025-12-28

---

## 0. TL;DR for the developer

| | Finding |
|---|---|
| **The workspace does not compile.** | 3 independent hard errors (2 wrong third-party API/paths, 1 borrow-check error). `cargo check --workspace` fails, so the `Rust Workspace Check & Tests (Windows)` CI job must be red. Everything else in this document is unreachable until these are fixed. |
| **9 security issues**, 3 of them behaviour-breaking | Filter bypass by URL case, an inverted `$denyallow`, a remote crash of the matching engine, plaintext WireGuard private-key serialization, CRLF injection into upstream proxies, weak parental-password hashing. |
| **18 correctness bugs** | Including two features that are pure no-ops (`pauseFiltering`, per-site exclusions are write-only dead state), statistics that are silently thrown away, and a filter DB that lives only in memory. |
| **Frontend story** | TS compiles clean, `vite build` succeeds. Bugs are logical, not type-level. |
| **Good news** | 82 Rust unit tests pass, the lockfile is committed, `CancellationToken`-free `Mutex` usage is mostly sound, and the arithmetic/DNS-wire parsing is better than average. The problems are concentrated in the network-rule matcher and the service/IPC glue. |

**How to verify everything below:** the three build errors and four runtime bugs were reproduced mechanically — exact commands and outputs are in [§7 Reproduction](#7-reproduction). Ready-to-paste probe tests are in `repro/`.

**Suggested fix order:** §1 (compile) → §2 (security) → §3 (correctness) → §4 (robustness) → §5 (improvements).

---

## 1. Build blockers — nothing else matters until these are green

### B1 · `ipnet` is missing the `serde` feature → 12 compile errors
**File:** `Cargo.toml:33` · **Severity:** blocker

```toml
ipnet = "2.10"        # no serde support enabled
```
`crates/sievewire-tunnel/src/config.rs` and `split.rs` put `IpNet` inside `#[derive(Serialize, Deserialize)]` structs:

```
error[E0277]: the trait bound `IpNet: serde::Deserialize<'de>` is not satisfied  (×9)
error[E0277]: the trait bound `IpNet: serde::Serialize` is not satisfied        (×3)
--> crates/sievewire-tunnel/src/config.rs:44,47,52,57
--> crates/sievewire-tunnel/src/split.rs:25,29
```

**Fix**
```toml
ipnet = { version = "2.10", features = ["serde"] }
```

---

### B2 · `ruzstd::decoding::StreamingDecoder` does not exist in the locked version
**File:** `crates/sievewire-mitm/src/pipeline.rs:149` · **Severity:** blocker

```rust
let mut decoder = ruzstd::decoding::StreamingDecoder::new(input)   // E0433
```
`Cargo.lock` pins `ruzstd 0.7.3`, where the type is re-exported at the crate root (`ruzstd::StreamingDecoder`); the `decoding` module was made private/renamed in the 0.7 line. `sievewire-mitm` — the TLS/HTTP interception core — does not build.

**Fix**
```rust
let mut decoder = ruzstd::StreamingDecoder::new(input)
    .map_err(|e| CodecError::Zstd(e.to_string()))?;
```
Pin the exact version in `Cargo.toml` (`ruzstd = "=0.7.3"`) so a future `cargo update` cannot silently re-break this.

---

### B3 · Borrow-check error in the matcher (`E0506`)
**File:** `crates/sievewire-filter/src/matcher.rs:499-508` · **Severity:** blocker

```
error[E0506]: cannot assign to `result.status` because it is borrowed
   --> crates/sievewire-filter/src/matcher.rs:503
499 |         if let Some(winner) = result.winning_basic_rule() {
    |                               ------ `result.status` is borrowed here
503 |                 result.status = MatchStatus::Blocked;
504 |                 if let Some(ref rk) = winner.redirect_key {
```

**Fix** — clone the winner (or just pre-extract `redirect_key`) so the borrow ends before the mutation:
```rust
let winner = result.winning_basic_rule().cloned();
if let Some(winner) = winner {
    if winner.is_whitelist() {
        result.status = MatchStatus::Whitelisted;
    } else {
        result.status = MatchStatus::Blocked;
        if let Some(ref rk) = winner.redirect_key {
            result.redirect = self.redirects.lookup(rk).cloned();
        }
    }
}
```

**While you are in this function:** `match_request` currently decides the status from the **Basic** slot only, so a `$important` rule that lands in another slot (e.g. `$redirect-rule`, `$csp`) can never win over a whitelist. Consider centralising the `$important > whitelist` (and the `$badfilter` cancellation) precedence into one function and unit-testing the 4×2 matrix.

---

## 2. Security findings

### S1 · Filter bypass: capitalising the host defeats URL matching 🔴
**File:** `crates/sievewire-filter/src/matcher.rs:661-666` · **Severity:** high · **Verified**

```rust
fn extract_host(raw: &str) -> Option<&str> {
    let parsed = Url::parse(raw).ok()?;
    let host = parsed.host_str()?;          // url crate lowercases this...
    let start = raw.find(host)?;            // ...so this fails on "https://TRACKER.com"
    Some(&raw[start..start + host.len()])
}
```
`host_str()` always returns the lowercased host, but `raw.find(host)` searches the **original** string. Any mixed-case host makes the lookup return `None`, so `match_request` falls back to `host = ""` and every `||domain^` rule and `$domain=` check silently fails to match.

Reproduced (`repro/filter_audit_probe.rs`):
```
lowercase host -> Blocked
UPPERCASE host -> NotFound      <-- should be Blocked
```

This is directly exploitable: browsers normally lowercase, but anything that feeds the matcher an un-normalised URL (system proxy CONNECT authority, PAC/hosts-mode traffic, HTTP/1.0 `Host:`, a malicious local page, a bookmarklet) bypasses the entire filter list.

**Fix** — return an owned, normalised host and never slice the raw URL:
```rust
fn extract_host(raw: &str) -> Option<String> {
    Url::parse(raw).ok()?.host_str().map(|h| h.to_ascii_lowercase())
}
```
Then update call sites: `let host = extract_host(req.url).unwrap_or_default();` stays valid (`String`), and `ref_host` becomes `Option<String>`. Add the uppercase-host case to the matcher test suite.

---

### S2 · `$denyallow` / `$to` logic is inverted (rule matches only the domains it should exempt) 🔴
**File:** `crates/sievewire-filter/src/matcher.rs:598-601` · **Severity:** high · **Verified**

```rust
// Target domain check ($denyallow= / $to=)
if !rule.to_include.is_empty() && !rule.to_include.iter().any(|d| host_matches(host, d)) {
    return false;
}
```
`$denyallow=a.com` means *"apply this block everywhere **except** a.com"*. The code does the opposite: it only matches when the host **is** in the denyallow list.

Reproduced with `||tracker.com^$denyallow=api.tracker.com`:
```
api.tracker.com -> Blocked    <-- must be allowed
tracker.com     -> NotFound   <-- must be Blocked
```
Note the rule as written is self-contradictory (anchored to `tracker.com`, requires host `api.tracker.com`), so **any** denyallow rule can effectively never fire as intended. Every filter list that ships `$denyallow` is broken, and the user-visible symptom is "my allowlist doesn't work / my block doesn't work".

**Fix**
```rust
// $denyallow / $to: hosts listed here are EXEMPT from this rule
if !rule.to_include.is_empty() && rule.to_include.iter().any(|d| host_matches(host, d)) {
    return false;
}
```
Add tests: exempted host → `NotFound`, other host → `Blocked`, subdomain of exempted host → exempted.

---

### S3 · Remote crash: any non-ASCII URL panics the matcher (and poisons the engine) 🔴
**File:** `crates/sievewire-filter/src/matcher.rs:753`, `762`, `777` · **Severity:** high (DoS) · **Verified**

`find_with_separator` advances the search cursor **one byte at a time** and then slices the string:

```rust
let mut pos = 0;
while pos <= haystack.len() {
    ...
    if !haystack[cursor..].starts_with(seg) { ... }   // 753: panics mid-char
    pos += 1;                                          // 777: can land inside UTF-8
}
```
Reproduced (`repro/filter_audit_probe2.rs`, rule `abc^def`, URL `https://exämple.com/zzzabcXdef`):
```
thread 'probe_utf8_separator_panic' panicked at matcher.rs:753:
start byte index 11 is not a char boundary; it is inside 'ä' (bytes 10..12 of string)
```

Why this is worse than a single dropped request: `UrlMatcher.inner` is an `RwLock` and **every** access is `self.inner.read().unwrap()` / `.write().unwrap()`. One panic poisons the lock, so *all subsequent* `match_request` calls panic too — the filtering engine dies permanently for the life of the process. Any page can trigger it by requesting a URL with a non-ASCII path segment (IRIs are legal and common) while any `^`-separator rule is loaded.

**Fix** — do the scan on bytes (also ~free performance win), and stop unwrapping poisoned locks:
```rust
fn find_with_separator(haystack: &str, needle: &str, _strict: bool) -> Option<(usize, usize)> {
    let hay = haystack.as_bytes();
    let is_sep = |b: u8| matches!(b, b'/' | b':' | b'?' | b'=' | b'&' | b'#' | b';');
    if !needle.contains('^') {
        return haystack.find(needle).map(|pos| (pos, needle.len()));
    }
    let segs: Vec<&[u8]> = needle.split('^').map(str::as_bytes).collect();
    for pos in 0..=hay.len() {
        let mut cursor = pos;
        let mut ok = true;
        for (i, seg) in segs.iter().enumerate() {
            if !hay[cursor..].starts_with(seg) { ok = false; break; }
            cursor += seg.len();
            if i + 1 < segs.len() {
                if cursor < hay.len() && !is_sep(hay[cursor]) { ok = false; break; }
                if cursor < hay.len() { cursor += 1; }
            }
        }
        if ok { return Some((pos, cursor - pos)); }
    }
    None
}
```
```rust
// in match_request / add_rule / clear_rule — survive a poisoned lock instead of cascading
let st = self.inner.read().unwrap_or_else(|e| e.into_inner());
```
Also drop the unused `_strict` parameter (it is passed `pattern.starts_with('^')` and ignored — the anchoring intent was never implemented).

---

### S4 · WireGuard private key is written in plaintext by `Serialize` despite the "redacted" type 🔴
**File:** `crates/sievewire-tunnel/src/config.rs:13` · **Severity:** high · **Verified**

```rust
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]   // <-- derived Serialize
pub struct RedactedKey(String);
```
`Debug`/`Display` are hand-written to print `[REDACTED]`, but the derived `Serialize` emits the inner `String`. Any `serde_json::to_string(&WireGuardConfig)` — the natural thing to do in a Tauri command, a settings-persist path, or a log line — leaks the private key.

Reproduced (`repro/tunnel_secret_probe.rs`):
```
Debug = [REDACTED]
JSON  = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="        <-- leaked

serialized config: {"interface":{"private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", ...}}
```
This is a **false sense of security**: the type name and doc-comment claim protection that does not exist. For a VPN client the private key is the single most sensitive secret it holds.

**Fix** — never serialize secrets into DTOs. Two options:

```rust
// (a) redact on the wire
impl serde::Serialize for RedactedKey {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str("[REDACTED]")
    }
}
// deserialize must then NOT accept "[REDACTED]" silently — reject it explicitly
```
```rust
// (b) better: keep secrets out of the serializable struct entirely
#[derive(Serialize, Deserialize)]
pub struct WireGuardConfig {          // what crosses IPC to the webview
    pub interface: InterfaceConfigPublic,   // no key field at all
    pub peers: Vec<PeerConfigPublic>,
}
#[derive(Serialize, Deserialize)]
pub struct WireGuardSecrets { private_key: RedactedKey, preshared_keys: Vec<RedactedKey> }
```
Add a regression test that asserts `serde_json::to_string(&cfg)` does not contain the key material.

---

### S5 · CRLF injection into upstream proxy requests
**File:** `crates/sievewire-mitm/src/oproxy.rs:81-95` · **Severity:** high

```rust
let mut req = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n");
```
`host` is interpolated raw. It originates from the client's `CONNECT` authority — i.e. is attacker-controlled. A host containing `\r\n` lets a malicious page inject arbitrary headers (including `Proxy-Authorization`) into the authenticated connection to the user's upstream proxy, and can smuggle a second request.

**Fix** — validate before formatting, and prefer `Url`/`SocketAddr` parsing over string building:
```rust
fn validate_authority(host: &str) -> Result<(), OproxyError> {
    if host.is_empty()
        || host.len() > 255
        || host.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'/' || b == b'\\' || b == b'@')
    {
        return Err(OproxyError::InvalidHost(host.to_string()));
    }
    Ok(())
}
```
Do the same for `build_socks4/5_*` (they are length-safe, but `is_connect_allowed`-style host checks should still be asserted).

---

### S6 · Parental-control password hashed with single-round SHA-256, in the webview
**File:** `src/utils/validators.ts:187-211` · **Severity:** high

```ts
const payload = new TextEncoder().encode(`${saltHex}:${secret}`);
const digest = await crypto.subtle.digest('SHA-256', payload);   // one round, no KDF
...
return actualHex === expectedHex;                                 // not constant-time
```
Problems:
1. **No work factor.** One SHA-256 of a short PIN/password is brute-forced in milliseconds on a GPU. Parental controls exist precisely to resist a motivated child; this does not.
2. **Hashing happens in the renderer**, so the plaintext password exists in the webview and the hash is what the "protected" side trusts — anyone who can edit `localStorage` sets their own hash.
3. `===` on hex strings is not constant-time (minor, but free to fix).

The Rust side already has the correct primitive — `argon2` + `OsRng` salt in `parental_sb.rs::hash_parental_password` / `verify_parental_password`. The frontend duplicate should be deleted, not fixed.

**Fix** — route hashing/verification through IPC:
```ts
// validators.ts — remove createSaltedHash/verifySaltedHash
// bridge.parentalControl.setPassword(plaintext)  -> svc: hash_parental_password()
// bridge.parentalControl.verify(plaintext)       -> svc: verify_parental_password()
```
If a JS fallback must exist, use PBKDF2 with ≥ 600 000 iterations:
```ts
const key = await crypto.subtle.importKey('raw', enc.encode(secret), 'PBKDF2', false, ['deriveBits']);
const bits = await crypto.subtle.deriveBits(
  { name: 'PBKDF2', salt, iterations: 600_000, hash: 'SHA-256' }, key, 256);
```
and compare with `crypto.subtle.timingSafeEqual`-equivalent (compare in Rust or use a constant-time loop).

---

### S7 · `extensionHost.addRule` accepts privileged rule text from any IPC client
**File:** `crates/sievewire-svc/src/lib.rs:377-392` · **Severity:** high (privilege boundary)

```rust
("extensionHost", "addRule") => {
    let rule = req.params.get("ruleText").and_then(Value::as_str).unwrap_or("").trim();
    if !rule.is_empty() {
        self.user_rules.lock().expect("rules lock").push(rule.to_string());
```
No parsing, no `is_trusted` distinction, no length cap, no dedupe. The client here is the **browser companion**, which any web page can poke via `runtime.sendMessage`. If these rules are later fed to `UrlMatcher::add_rule` with `is_trusted = true` (the easy wiring), a page can install `$replace`, `$removeparam`, `$removeheader`, `$hls`, `$urltransform` — the exact modifier set `TRUSTED_ONLY_MASK` exists to protect — i.e. rewrite arbitrary response bodies and strip security headers on every site the user visits.

**Fix** — validate and force the untrusted path:
```rust
("extensionHost", "addRule") => {
    let rule = req.params.get("ruleText").and_then(Value::as_str).unwrap_or("").trim();
    if rule.is_empty() || rule.len() > 2048 {
        return err_resp(req.id, -32602, "ruleText missing or too long".into());
    }
    // Reject scriptlets/cosmetic HTML rules coming from the extension surface.
    if rule.contains("#%#") || rule.contains("$$") || rule.contains("#$#") {
        return err_resp(req.id, -32602, "rule type not allowed from extension".into());
    }
    match sievewire_filter::parse_rule(rule, USER_FILTER_ID, /* is_trusted */ false) {
        Ok(_) => { /* store */ ok_resp(req.id, json!(true)) }
        Err(e) => err_resp(req.id, -32602, e.to_string()),
    }
}
```
Also cap `user_rules` (e.g. 1 000 entries) and reject duplicates.

---

### S8 · Chromium native-messaging manifest ships a placeholder extension ID
**File:** `crates/sievewire-host/src/lib.rs:156` · **Severity:** medium-high (fails closed today, dangerous if guessed at)

```rust
let origins = vec!["chrome-extension://sievewirecompanionchromiumplaceholder00/".to_string()];
```
Chrome extension IDs are exactly 32 chars from `a`–`p`; this string is 38 chars with invalid glyphs, so Chromium will never match it and **Native Messaging always fails** — the entire browser companion feature is dead. Worse: the file invites a "just make it load" fix, and `allowed_origins` is the *only* thing preventing any installed extension from driving the privileged native host.

**Fix** — generate it from the real, pinned ID and guard it:
```rust
pub const CHROMIUM_EXTENSION_ID: &str = "abcdefghijklmnopabcdefghijklmnop"; // real, from the store listing

#[test]
fn chromium_origin_is_a_valid_extension_id() {
    let id = CHROMIUM_EXTENSION_ID;
    assert_eq!(id.len(), 32, "Chrome extension IDs are 32 chars");
    assert!(id.bytes().all(|b| (b'a'..=b'p').contains(&b)), "IDs use a-p only");
}
```
Never fall back to `"*"` or a wildcard origin.

---

### S9 · Panic on non-ASCII `sdns://` input (char-boundary slicing)
**File:** `crates/sievewire-dns/src/stamp.rs:106-109` · **Severity:** medium (DoS)

```rust
if input.len() < SDNS_PREFIX.len()
    || !input[..SDNS_PREFIX.len()].eq_ignore_ascii_case(SDNS_PREFIX)
```
The length check is in **bytes**, the slice is at byte 7. Input such as `"sdns:/éxyz"` (byte 6–7 inside `é`) panics with *"byte index 7 is not a char boundary"*. This is reachable from any UI field that accepts a DNS stamp, and from `SettingsSuiteView`'s upstream validator path.

**Fix**
```rust
let after_scheme = match input.get(..SDNS_PREFIX.len()) {
    Some(p) if p.eq_ignore_ascii_case(SDNS_PREFIX) => &input[SDNS_PREFIX.len()..],
    _ => return Err(StampError::NotAStamp),
};
```
Grep for the same pattern elsewhere (`&s[..N]`, `s[a..b]` after a `len()` check) — `matcher.rs` and `flm/preprocessor.rs` have similar shapes.

---

## 3. Correctness bugs

### C1 · Regex rules pick a "shortcut" token from regex source → rule silently never matches 🔴
**File:** `crates/sievewire-filter/src/matcher.rs:1056` · **Severity:** high · **Verified**

```rust
(PatternKind::Regex(re), extract_shortcut(inner))    // inner = the regex source
```
`extract_shortcut` returns the first run of 5 `[a-z0-9._-]` characters it finds, then the matcher only considers a rule if that 5-char window appears in the URL. For `/foo|zzzzzads/` the shortcut is `zzzzz`, so a URL containing `foo` never becomes a candidate.

Reproduced (`repro/filter_audit_probe.rs`):
```
regex alternation match -> NotFound     <-- rule /foo|zzzzzads/ vs /foobar.js
```
Silent false negatives in a blocker are the worst failure mode — nothing logs, nothing errors, ads just appear.

**Fix** — regexes cannot be indexed by literal tokens:
```rust
(PatternKind::Regex(re), None)   // goes into `leftovers`, always evaluated
```
If you want to keep the optimisation, only use a shortcut when the regex is *provably* a plain literal (no metacharacters at all): `if !inner.bytes().any(|b| b"\\^$.*+?()[]{}|".contains(&b)) { extract_shortcut(inner) } else { None }`.

---

### C2 · `$removeheader` whitelist can never exempt anything (`&& false` dead expression)
**File:** `crates/sievewire-filter/src/modifiers.rs:203` · **Severity:** medium

```rust
fn eval_header_decision(...) -> bool {
    ...
    if matched_important_wl { return false; }
    if matched_bl { return true; }        // ignores `matched_wl` entirely
    !matched_wl && false                  // == false, always
}
```
`matched_wl` is computed and then used only in an expression that is always `false`. A plain `@@||site^$removeheader=x-analytics` therefore does **not** protect that header, because the blacklist branch returns first.

**Fix**
```rust
if matched_important_wl { return false; }
matched_bl && !matched_wl
```

---

### C3 · `$removeparam` honours only `$important` whitelists
**File:** `crates/sievewire-filter/src/modifiers.rs:295-305` · **Severity:** medium

```rust
let wl_important = rules.iter().any(|r| r.is_whitelist && r.is_important && r.matches_pair(&k, &v));
let bl = !wl_important && rules.iter().any(|r| !r.is_whitelist && r.matches_pair(&k, &v));
```
A normal whitelist rule (`@@...$removeparam=token`) is ignored, so a user's "don't strip this parameter" rule does nothing. Inconsistent with `apply_cookie_request`, which does handle `wl_any`.

**Fix**
```rust
let wl_important = rules.iter().any(|r| r.is_whitelist && r.is_important && r.matches_pair(&k, &v));
let wl = rules.iter().any(|r| r.is_whitelist && r.matches_pair(&k, &v));
let bl = !wl_important && !wl && rules.iter().any(|r| !r.is_whitelist && r.matches_pair(&k, &v));
```

---

### C4 · Statistics are reset and thrown away — never persisted
**File:** `crates/sievewire-svc/src/lib.rs:106-119` · **Severity:** high (data loss)

```rust
pub fn flush_if_due(&mut self, now_unix: u64, force: bool) -> bool {
    ...
    self.requests_total = 0;      // zeroed
    self.blocked_total = 0;       // ...and never written anywhere
    self.dns_queries_total = 0;
    self.last_flush_unix = now_unix;
    self.flushed_batches += 1;
    true
}
```
The method is named `flush`, the constant is `STATS_FLUSH_INTERVAL_SECS`, and the only caller (`svc` `stats.flush` RPC) reports `{"flushed": true}`. But the counters are discarded instead of being handed to a store. Every statistic the UI shows for a session evaporates — for a privacy product, "we counted 4 000 blocked trackers, then forgot" is a headline bug.

**Fix** — return the batch, let the caller persist it:
```rust
pub fn flush_if_due(&mut self, now_unix: u64, force: bool) -> Option<StatsBatch> {
    if !force && now_unix.saturating_sub(self.last_flush_unix) < STATS_FLUSH_INTERVAL_SECS {
        return None;
    }
    let batch = StatsBatch { requests: self.requests_total, blocked: self.blocked_total,
                             dns: self.dns_queries_total, at: now_unix };
    self.requests_total = 0; self.blocked_total = 0; self.dns_queries_total = 0;
    self.last_flush_unix = now_unix; self.flushed_batches += 1;
    Some(batch)
}
```
and call `flm_store.record_stats(batch)` in the same place. Add a test asserting counters survive a flush.

---

### C5 · Filter-list database is in-memory only — all filter data dies with the process
**File:** `crates/sievewire-svc/src/lib.rs:458` · **Severity:** high (data loss)

```rust
StartupStage::FlmDb => {
    let store = FlmStore::open_in_memory(None).map_err(|e| e.to_string())?;
```
A `FlmStore::open(path, key)` exists and is unused. On every service start the user's filter lists, subscriptions, disabled-rule overrides and integrity signatures are gone; combined with C4 nothing at all is durable. Also note `integrity_key: None`, which disables the whole signature subsystem the crate was built for.

**Fix**
```rust
StartupStage::FlmDb => {
    let dir = std::env::var("PROGRAMDATA").map(|p| format!(r"{p}\SieveWire")).unwrap_or_else(|_| ".".into());
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let key = load_or_create_integrity_key(&dir)?;      // persisted, DPAPI-protected
    let store = FlmStore::open(format!(r"{dir}\filters.db"), Some(&key)).map_err(|e| e.to_string())?;
    *self.flm_store.lock().expect("flm lock") = Some(store);
    Ok(())
}
```

---

### C6 · Pause and per-site-exclusion state is write-only: the features are no-ops 🔴
**Files:** `crates/sievewire-svc/src/lib.rs:128-130, 290-299, 320-374` · **Severity:** high

`ephemeral_pauses`, `persistent_site_exclusions`, `persistent_https_exclusions` and `user_rules` are written by the RPC handlers and **never read by any code path** (verified: every reference is a declaration, an insert, or a `remove`):

```
crates/sievewire-svc/src/lib.rs:290  -> add_ephemeral_pause   (insert)
crates/sievewire-svc/src/lib.rs:297  -> remove_ephemeral_pause(remove)
crates/sievewire-svc/src/lib.rs:350  -> persistent_site_exclusions.insert/remove
```
So:
* The extension's **"pause for 30s"** returns `{"paused": true}` and pauses nothing.
* The extension's **per-site toggle** returns `{"persistent": true}` and filtering continues.
* The tray's **"Pause 30s"** item additionally sends `"url": ""` (`src-tauri/src/main.rs:210`), so it inserts an empty-string host — and no timer is ever scheduled, so even a wired-up pause would never expire.

This is worse than a missing feature: the UI actively lies to the user about their protection state, and people make privacy decisions based on it.

**Fix** — (1) consult the sets where requests are decided, (2) implement expiry, (3) validate the host:

```rust
// in the per-request decision path
let host = extract_host(url)?;
if state.is_paused(&host) || state.is_site_excluded(&host) {
    return Decision::Bypassed;
}
```
```rust
struct Pause { host: String, until: Instant }
// sweeper: drop expired pauses; reject empty host with -32602
```
Also remove the tray's `"url": ""` call or replace it with a global `protection.pause { seconds }` RPC that has a real timer.

---

### C7 · Filtering-log "pause" disables collection in the backend, losing records
**File:** `src/components/views/FilteringLogView.tsx:84-108` · **Severity:** medium

```tsx
useEffect(() => {
  void sieveWireBridge.filteringLog.setActive(true).then(...);
  const unsub = sieveWireBridge.events.subscribe((ev) => { if (paused) return prev; ... });
  return () => { unsub(); void sieveWireBridge.filteringLog.setActive(false); ... };
}, [paused]);                       // <-- re-runs on every pause toggle
```
The effect depends on `paused`, so toggling pause tears down the subscription **and calls `setActive(false)`**, telling the service to stop capturing records; on resume everything captured in the meantime is gone, and `getRecentRecords` re-fetches (resetting the list). A "freeze the view" button has become "delete the log".

**Fix** — mount-time-only subscription, gate the reducer instead:
```tsx
const pausedRef = useRef(paused);
useEffect(() => { pausedRef.current = paused; }, [paused]);

useEffect(() => {
  void sieveWireBridge.filteringLog.setActive(true);
  const unsub = sieveWireBridge.events.subscribe((ev) => {
    if (ev.type !== 'NewFilteringLogRecord' || pausedRef.current) return;
    setRecords((prev) => [ev.record, ...prev].slice(0, MAX_RECORDS_COUNT));
  });
  return () => { unsub(); void sieveWireBridge.filteringLog.setActive(false); };
}, []);                              // <- no `paused` dependency
```

---

### C8 · DNS cache stores responses keyed on the *response's* question, never checked against the request
**File:** `crates/sievewire-dns/src/cache.rs:244-266` · **Severity:** medium (hardening)

```rust
let Some(q) = resp.questions.first() else { return false; };
...
let key = make_cache_key(q.qtype, q.qclass, req.cd, req.do_bit, &q.name);
```
Nothing verifies that `resp.question == req.question`. A misbehaving or malicious upstream can therefore populate entries for names the client never asked about (cache flooding), and any code path that reuses a response for a second request inherits the mismatch. Standard DNS-resolver hardening requires this check before caching.

**Fix**
```rust
let Some(q) = resp.questions.first() else { return false; };
let Some(req_q) = req.questions.first() else { return false; };
if !q.name.eq_ignore_ascii_case(&req_q.name) || q.qtype != req_q.qtype || q.qclass != req_q.qclass {
    return false;   // response does not answer this query -> poison, drop
}
```
(You already do the right thing on the `get` side by re-attaching `req.questions`.)

---

### C9 · RCS patch applier drops the trailing newline and rewrites CRLF → checksum mismatch
**File:** `crates/sievewire-flm/src/diff.rs:194` · **Severity:** medium

```rust
let base_lines: Vec<String> = base_text.lines().map(ToOwned::to_owned).collect();
...
let output = result.join("\n");
if let Some(expected_hash) = directive.checksum {
    if !constant_time_eq(&blake3_hex(&output), &expected_hash) { return Err(InvalidChecksum); }
}
```
`str::lines()` strips the final `\n` (and normalises `\r\n` → no `\r`). The re-joined text therefore lacks the file's trailing newline and has LF line endings where the original had CRLF. The BLAKE3 hash of that text will not match the publisher's `checksum:` — so **differential updates fail closed for any list that ends with a newline or uses CRLF**, which is nearly all of them. The failure is silent until the update step, then the whole subscription falls back to full download (or errors).

**Fix** — preserve the exact terminator:
```rust
let had_trailing_nl = base_text.ends_with('\n');
let crlf = base_text.contains("\r\n");
let sep = if crlf { "\r\n" } else { "\n" };
let mut output = result.join(sep);
if had_trailing_nl { output.push_str(sep); }
```
and hash `output.as_bytes()` exactly as the publisher does. Add tests with LF/CRLF/no-trailing-newline inputs.

---

### C10 · RCS patch: unchecked arithmetic and unvalidated edit ordering
**File:** `crates/sievewire-flm/src/diff.rs:143, 180-192` · **Severity:** medium

```rust
if line == 0 || line + count - 1 > base_lines.len() { ... }   // overflows for huge `count`
...
// Apply edits onto base lines (RCS diffs target base line indices; apply in reverse order).
for edit in ops.into_iter().rev() {
```
Two problems:
1. `line + count - 1` and `i + count > body.len()` can overflow `usize` on a crafted patch (panic in debug, wrap in release → silent corruption). Patch text is downloaded content.
2. Reversing the collected ops is only correct if they are in ascending line order. Nothing validates or sorts them; a patch with descending/duplicate line numbers silently produces a wrong rule list that then *passes* the checksum only if the attacker computed it.

**Fix**
```rust
let last = line.checked_add(count.saturating_sub(1)).ok_or(ParserError::BrokenPatch { reason: "overflow".into() })?;
if line == 0 || count == 0 || last > base_lines.len() { return Err(...); }
...
ops.sort_by_key(|e| match e { EditOp::Delete { start_line, .. } => *start_line,
                              EditOp::Add { after_line, .. } => *after_line });
if let Some(w) = ops.windows(2).find(|w| key(&w[0]) > key(&w[1])) { return Err(/* out of order */); }
```

---

### C11 · `http_space_juggling` corrupts non-UTF-8 bytes while claiming to be length-preserving
**File:** `crates/sievewire-mitm/src/antidpi.rs:183-187` · **Severity:** medium

```rust
/// Length-preserving HTTP space juggling:
let text = String::from_utf8_lossy(http_req);        // invalid bytes -> U+FFFD (3 bytes)
let step1 = text.replacen("GET ", "GET  ", 1);
let step2 = step1.replacen("Host: ", "Host:", 1);
step2.into_bytes()                                    // length and content both changed
```
Any request whose body/header contains a non-UTF-8 byte (raw binary POST, latin-1 header, `\x00` in a cookie) is silently corrupted and grows by 2 bytes per replacement. The upstream server sees a broken request. The test only covers pure ASCII, which is why this passed CI.

**Fix** — do it on bytes:
```rust
pub fn http_space_juggling(http_req: &[u8]) -> Vec<u8> {
    let mut out = http_req.to_vec();
    if let Some(i) = find_sub(&out, b"GET ")   { out.insert(i + 4, b' '); }
    if let Some(i) = find_sub(&out, b"Host: ") { out.remove(i + 5); }
    out
}
```

---

### C12 · `&& false`-style dead branch check: `apply_html_rules` reports rules as "removed" that matched nothing
**File:** `crates/sievewire-filter/src/html_cosmetics.rs:250-262` · **Severity:** low-medium

```rust
handlers.push(element!(css_sel, move |el| { el.remove(); Ok(()) }));
removed_rules.push(rule.raw_text.clone());        // pushed unconditionally, before any match
```
Every blocker rule is appended to the returned `removed_rules` even when the selector never matched an element, while the content-matcher path (below) carefully tracks `matched_any`. The filtering log therefore attributes removals to rules that did nothing — which makes debugging a broken site impossible and corrupts rule-usage statistics.

**Fix** — count real removals with an `Arc<AtomicUsize>`/`Cell` per handler and only push when it fired.

---

### C13 · `parseWireGuardConf` keeps only the last peer, silently discarding the rest
**File:** `src/utils/validators.ts:130-175` · **Severity:** medium

```ts
} else if (section === 'peer') {
  if (key === 'publickey') peerPublicKey = val;      // overwritten per [Peer]
  ...
```
A multi-peer `.conf` (valid and common — split tunnel, several endpoints) reports `valid: true` while importing only the final peer. The user's traffic silently goes through the wrong tunnel.

**Fix** — accumulate `peers: PeerConf[]`, validate each, and surface "N peers imported". Also tighten the key check (see I6): `val.length >= 16` accepts any string — validate base64 → exactly 32 bytes.

---

### C14 · Settings migration is gated on an exact version string → silent wipe on any other version
**File:** `src/contracts/mockBridge.ts:129` · **Severity:** medium (data loss)

```ts
if (parsed?.settings?.schemeVersion === '1370') {
  ... return migrated
}
} catch { }
return { ...fresh defaults... };      // any other version -> user settings gone
```
Any version other than exactly `'1370'` (older, newer, absent — e.g. after a downgrade or a hand-edited payload) falls through to fresh defaults. All settings, allow-lists and parental configuration are discarded without a message.

**Fix** — compare versions rather than matching one literal, migrate forward step by step, and preserve unknown fields:
```ts
const v = Number(parsed?.settings?.schemeVersion ?? 0);
if (v > 0 && v <= CURRENT_SCHEME) {
  return { ...parsed, settings: migrateSettings(parsed.settings, v) };
}
// v > CURRENT_SCHEME: keep the data, warn, do not destroy it
```

---

### C15 · `is_enabled` event field carries the HTTPS-filtering flag
**File:** `crates/sievewire-svc/src/lib.rs:371-374` · **Severity:** low

```rust
self.event_bus.publish(ServiceEvent::HttpsFilteringStatusChanged {
    domain: host.clone(),
    is_enabled: is_https,        // field is named is_enabled, value is isHttpsEnabled
});
```
Any consumer reading `is_enabled` gets the HTTPS toggle instead of the site toggle. Rename the payload fields to `site_enabled` / `https_enabled` so the two cannot be confused.

---

### C16 · `extract_host` in the service mangles IPv6 and userinfo URLs
**File:** `crates/sievewire-svc/src/lib.rs:554-565` · **Severity:** low-medium

```rust
let trimmed = raw.trim().trim_start_matches("https://").trim_start_matches("http://");
trimmed.split(['/', ':', '?']).next().unwrap_or(trimmed).to_ascii_lowercase()
```
* `https://[::1]:8443/x` → `"["` (splits on the first `:` inside the v6 literal).
* `https://user@host/x` → `"user@host"`.
* `"https://"` → `""`, which then becomes an exclusion/pause entry for the empty host.
* Also only `http`/`https` are stripped, so `sievewire://`/`wss://` leak through.

**Fix** — use the `url` crate, the same way `matcher.rs` should:
```rust
fn extract_host(raw: &str) -> Option<String> {
    Url::parse(raw.trim()).ok()?.host_str().map(|h| h.to_ascii_lowercase())
}
```
and reject `None` in the RPC handlers with `-32602`.

---

### C17 · `apply_cookie_response` ignores `Max-Age` when only `Expires` is present
**File:** `crates/sievewire-filter/src/modifiers.rs:600-620` · **Severity:** low

`existing_max_age` is parsed only from a `Max-Age=` segment; a cookie with `Expires=` and no `Max-Age` is treated as "unbounded" (`None => true`) and gets rewritten to the rule's `Max-Age` — potentially **extending** a lifetime that `Expires` had already shortened, contradicting the stated "never extend" rule (§4.2 3/4).

**Fix** — parse `Expires` too and take `min(max_age_secs, expires_delta_secs)` before comparing.

---

### C18 · `apply_html_rules` regex path rewrites HTML with a greedy `(?s)` pattern
**File:** `crates/sievewire-filter/src/html_cosmetics.rs:284-292` · **Severity:** low-medium

```rust
let open_pat = format!(r"(?is)<{}(?:\s[^>]*)?>(.*?)</{}>", escape(tag), escape(tag));
```
Content-matching `$$` rules bypass `lol_html` and run a regex over the **entire document**. `.*?` with `dot_matches_new_line` over megabytes of HTML is O(n²) in the worst case, nested tags of the same name pair wrongly (`<div><div>…</div></div>`), and self-closing/void tags (`<img … />`) are never matched. This also duplicates the streaming rewrite done 20 lines above.

**Fix** — express `:has-text()`/`tag-content` as `lol_html` handlers with a text-collecting chunk handler (`element!("tag", |el| { el.on_end_tag(...) })`), keeping the single-pass streaming model. If the regex must stay, bound the input (see R3).

---

## 4. Robustness / DoS

### R1 · Unbounded decompression — one small gzip expands to gigabytes
**File:** `crates/sievewire-mitm/src/pipeline.rs:121-155` · **Severity:** high

```rust
let mut decoder = GzDecoder::new(input);
decoder.read_to_end(&mut out)?;      // no output cap, for gzip / deflate / br / zstd
```
A malicious or compromised server returns a 1 KB gzip bomb; the proxy inflates it into RAM before the 10 MiB buffering threshold (`is_over_10mib_threshold`) is ever consulted — that threshold applies to the compressed body, not the decompressed one. With several concurrent hostile requests this OOMs the service (and the machine, since it is a Windows service).

**Fix**
```rust
const MAX_DECODED_BODY: u64 = 32 * 1024 * 1024;
let mut limited = decoder.take(MAX_DECODED_BODY + 1);
limited.read_to_end(&mut out)?;
if out.len() as u64 > MAX_DECODED_BODY {
    return Err(CodecError::TooLarge);
}
```
Apply per codec, and return the *original* body to the client instead of erroring when the cap is hit (fail open, don't break the page).

### R2 · Tauri IPC does a blocking pipe read with no timeout on the UI thread
**File:** `src-tauri/src/main.rs:104-121` · **Severity:** high (UI hang)

```rust
#[tauri::command]
fn ipc_call(request: IpcRequest) -> Result<IpcResponse, String> { send_pipe_request(&request) }
...
reader.read_until(b'\n', &mut line)     // blocks forever if svc hangs / dies mid-write
```
Synchronous Tauri commands run on the main thread, so a wedged service (or a half-written response) freezes the whole window with no recovery. `line` is also unbounded.

**Fix** — make the command `async` and put a deadline on the exchange:
```rust
#[tauri::command]
async fn ipc_call(request: IpcRequest) -> Result<IpcResponse, String> {
    tauri::async_runtime::spawn_blocking(move || send_pipe_request(&request))
        .await.map_err(|e| e.to_string())?
}
```
plus `reader.take(MAX_LINE)` / `set_read_timeout` inside `send_pipe_request`.

### R3 · No frame-size limit on the named-pipe IPC reader
**File:** `crates/sievewire-ipc/src/lib.rs:134-142` · **Severity:** medium

`decode_ipc_line` accepts arbitrary-length input, and the pipe reader (`main.rs`) accumulates until `\n`. A local process that can reach the pipe can OOM the service. Add `MAX_IPC_FRAME_BYTES = 1 << 20` and reject longer frames (the native-messaging host already does exactly this in `read_frame` — mirror that code).

### R4 · `SpinLock` poisoning is silently swallowed in the hot path but fatal in the matcher
**Files:** `cache.rs`, `oproxy.rs`, `tls.rs` use `.lock().ok()?` (survive poisoning); `matcher.rs` and `svc/lib.rs` use `.unwrap()` (panic cascade). Standardise on `unwrap_or_else(|e| e.into_inner())` for state locks, or use `parking_lot` where poisoning is not desired.

### R5 · `Regex::new` inside hot loops
**Files:** `content_editors.rs:374` (`apply_hls` compiles a regex **per line per pattern**), `matching` helpers in `userscripts.rs::glob_match`, `html_cosmetics.rs` text rules.
For a 10 000-line HLS playlist with 3 regex patterns that is 30 000 compilations per response. Precompile at rule-add time and store `Regex` in the parsed rule (as `$replace` already does).

---

## 5. Improvements (no bug — but worth doing)

### I1 · Pin the toolchain and the MSRV
There is no `rust-toolchain.toml` and no `rust-version`, but the committed `Cargo.lock` requires **rustc ≥ 1.88** (`encoding_rs 0.8.44`, `icu_* 2.4`, `time 0.3.55`), and `lol_html 2.9` needs let-chains. CI says `dtolnay/rust-toolchain@stable`, which means the build silently changes with every Rust release. Add:
```toml
# rust-toolchain.toml
[toolchain]
channel = "1.92.0"
components = ["rustfmt", "clippy"]
```
```toml
# Cargo.toml workspace
rust-version = "1.92"
```
Note also `cargo` warns: `unused field repository in workspace.package` — a `repository` field on `[workspace.package]` with no crate inheriting it. Add `repository.workspace = true` to each crate or drop the field.

### I2 · CI gaps
`.github/workflows/ci.yml`
* `cargo test --workspace --exclude sievewire-ui` runs **only on Windows**; nothing verifies the crates on Linux, where most of them are platform-independent.
* No `cargo clippy -- -D warnings` and no `cargo fmt --check`.
* The frontend job runs `bunx tsc --noEmit` twice (`Lint` step is literally `tsc --noEmit` again — see `package.json`).
* The clean-room check is `grep -rniE 'adguard|adtidy|208.54...' src crates src-tauri extension` — it only guards **literal strings**, so a comment mentioning the competitor fails the build while a copied implementation passes. It also exits non-zero on *any* match without whitelisting the legitimate citations in `specs/`.
* `gitleaks` is `continue-on-error: true`, i.e. the secret scan cannot fail the build.

Suggested:
```yaml
- run: cargo clippy --workspace --all-targets -- -D warnings
- run: cargo fmt --all -- --check
- run: cargo test --workspace --exclude sievewire-ui      # add an ubuntu-latest job
```

### I3 · Extension manifest mixes MV2 and MV3 syntax
`extension/manifest.json:7-10`
```json
"background": { "service_worker": "background.js", "scripts": ["background.js"] }
```
`background.scripts` is MV2-only; Chromium rejects the combination. If Firefox support is wanted, ship two manifests (`manifest.chrome.json` / `manifest.firefox.json`) rather than one hybrid. Also `popup.js` calls `api.tabs.query(...)` without the `tabs` permission — it works only because `activeTab` happens to be granted on action click; add `"tabs"` or document the dependency.

### I4 · LRU lookups are O(n)
`dns/cache.rs:174`, `mitm/ca.rs:353`, `mitm/tls.rs:340` all do `self.lru.iter().position(|k| k == key)` on a `VecDeque` for **every** hit. At `max_size` 10 000 that is a linear scan per DNS query. Use `hashlink::LruCache` or store the index/node with the entry.

### I5 · The matcher rebuilds candidate sets on every request and never de-duplicates rules
`matcher.rs:460-480`: `clear_rule` scans **all** rules and all buckets (`O(n·b)`) to remove one rule; `add_rule` happily stores the same text twice. For 100 k rules this makes hot-reload and rule editing quadratic. Keep a `HashMap<String, u64>` (raw_text → id) and an id→buckets index.

### I6 · `same_registrable_domain` ignores the Public Suffix List
`matcher.rs:645-657` takes the last two labels, so `a.co.uk` and `b.co.uk` are judged **same-site** (`co.uk` vs `co.uk`) and `$third-party`/`$first-party` rules misfire on every multi-label TLD (`co.uk`, `com.au`, `github.io`, …). Use `psl`/`publicsuffix` or embed the PSL.

### I7 · `$x-powered-by` is in the forbidden `$removeheader` list
`modifiers.rs:44`: `x-powered-by` is one of the 41 headers a rule may not remove — but stripping `X-Powered-By` is the canonical, harmless privacy rule that every filter list ships. It is not a security header (`content-length`, `referrer-policy`, `sec-fetch-*`, HSTS are). If the 41-name list is spec-mandated, add a documented carve-out for informational headers; otherwise remove it.

### I8 · `validate_csp_header` rejects valid CSP strings
`modifiers.rs:333-350`: any empty directive segment errors, so the extremely common trailing-semicolon form `default-src 'self';` is rejected (empty final segment). Trim trailing `;` before splitting, and validate directive *tokens* instead of only checking emptiness.

### I9 · SafeSearch patterns are unanchored
`parental_sb.rs:58-160`: `.*google.*/search.*q=` matches any URL containing those substrings, e.g. `https://evil.example/?next=google.com/search?q=`. It will append `safe=active` to unrelated sites (breaking them) and can be evaded by URL-encoding. Anchor on the host: `^https?://(?:[^/]*\.)?google\.[a-z.]+/search\b`.

### I10 · HAR writer output is not valid HAR
`pipeline.rs:355-390`: entries omit the HAR-1.2 required `startedDateTime`, `timings` object, `cache` and `headers`; `timings_ms` is collapsed into a single `time` integer and the "8-state machine" is cosmetic (`self.state` is set twice in a row without ever passing through the intermediate states). Any HAR viewer will reject the file. Either implement the spec properly or rename the type so nobody integrates against it.

### I11 · Dead options and unused code create a false sense of coverage
* `TlsConfigOptions::ech_enabled` and `prefer_pq_key_share` are accepted and **never read** by `build_downstream_server_config` — ECH is not configured at all. `mirror_pq_groups` / `tls12_h2_cipher_suite` are exported and untested-in-production (only `clippy`-invisible because they are `pub`).
* `WintunCapture::dry_run`, `SystemProxyAdapter::dry_run`, `WinWfpDnsFirewall::dry_run` are never read (3 compiler warnings) — the dry-run modes do not actually change behaviour.
* `send_toast` in the Tauri shell is an empty stub with a `let _ = (title, body);`.
* `svc` `IpcServer`, `DnsProxy`, `MitmListener` stages return `Ok(())` without starting anything — the startup ordering/rollback machinery is well-tested but three of eight stages are placeholders. That is fine for a phase plan, but the tracker should not claim the stage is implemented.

### I12 · Error surface: `-1` as a catch-all IPC error code
`svc/lib.rs` returns `err_resp(req.id, -1, ...)` for every startup failure, while the same file uses proper JSON-RPC codes (`-32601`, `-32602`) elsewhere. The UI's `TauriSieveWireBridge` special-cases `-32601` to fall back to mock data — so a genuine failure reported as `-1` is surfaced as an error (good), but a *missing* method silently returns fake data (bad in production). Gate the mock fallback behind `import.meta.env.DEV`.

### I13 · `#![deny(missing_docs)]` / doc-comment drift
Several doc comments describe behaviour the code does not implement, which will mislead the next reader (and any AI agent working in this repo):
* `diff.rs:126` — "validating checksum before swap" (`apply_patch_atomically` never validates a checksum).
* `stealth.rs:6` — "All 15 `AppliedStealthmodeOption` flags accounted for".
* `matcher.rs:6` — "`$important` precedence & two-tier `$badfilter` cancellation" (true for badfilter, but `$important` is only honoured inside the Basic slot, see B3).
* `pipeline.rs:327` — "incremental HAR writer".
* `immunity`: `verify_parental_password`'s "constant-time" claim is fine; `validators.ts`'s `sw-sha256` is not (see S6).
Either fix the code or the comment; drift here is what let S6 and S4 look "done".

### I14 · Test coverage is the root cause of most of §1–§3
All 82 tests pass, yet 3 compile errors and 4 verified runtime bugs exist — because nothing tests the paths that break:
* matcher: no mixed-case host, no non-ASCII URL, no `$denyallow` semantics, no regex-rule matching, no `$removeheader` whitelist.
* serialization: no round-trip test on `RedactedKey`.
* RCS patch: no CRLF/trailing-newline fixture.
Add the four probe files in `repro/` to the crates (they are written as normal `#[test]`s and compile against the current API — they fail today, which is the point).

---

## 6. Summary table

| ID | Severity | Area | One-line |
|---|---|---|---|
| B1 | blocker | build | `ipnet` missing `serde` feature → 12 errors |
| B2 | blocker | build | `ruzstd::decoding::StreamingDecoder` doesn't exist |
| B3 | blocker | build | `E0506` borrow error in `match_request` |
| S1 | high | matcher | Uppercase host defeats all URL rules |
| S2 | high | matcher | `$denyallow` inverted (blocks the allowlist, allows the block) |
| S3 | high | matcher | Non-ASCII URL panics + poisons the lock → engine dead |
| S4 | high | tunnel | WireGuard private key plaintext in `Serialize` |
| S5 | high | mitm | CRLF injection into upstream `CONNECT` |
| S6 | high | frontend | Parental password: 1× SHA-256 in the webview |
| S7 | high | svc | `addRule` from extension has no trusted-modifier gate |
| S8 | med-high | host | Placeholder Chromium extension ID → native messaging dead |
| S9 | medium | dns | Char-boundary panic on non-ASCII `sdns://` |
| C1 | high | matcher | Regex rules get a bogus shortcut → never match |
| C2 | medium | modifiers | `$removeheader` whitelist is a no-op (`&& false`) |
| C3 | medium | modifiers | `$removeparam` ignores non-important whitelists |
| C4 | high | svc | Statistics zeroed and discarded, never persisted |
| C5 | high | svc | Filter DB is `open_in_memory` → all data lost |
| C6 | high | svc | Pause/site-exclusion state is write-only (features are no-ops) |
| C7 | medium | frontend | Log "pause" stops backend capture → records lost |
| C8 | medium | dns | Cache accepts responses for a different question |
| C9 | medium | flm | RCS patch drops trailing newline/CRLF → checksum fails |
| C10 | medium | flm | Unchecked arithmetic + unordered edits in patch apply |
| C11 | medium | mitm | `from_utf8_lossy` corrupts binary requests |
| C12 | low-med | filter | `apply_html_rules` logs rules that never matched |
| C13 | medium | frontend | WG `.conf` parser keeps only the last peer |
| C14 | medium | frontend | Settings migration keyed to one exact version → silent wipe |
| C15 | low | svc | Event field `is_enabled` carries the HTTPS flag |
| C16 | low-med | svc | `extract_host` breaks IPv6/userinfo/empty URLs |
| C17 | low | modifiers | `$cookie` ignores `Expires` → can extend lifetime |
| C18 | low-med | filter | Regex HTML rewriting (O(n²), mis-nests, misses void tags) |
| R1 | high | mitm | Unbounded decompression (gzip bomb) |
| R2 | high | tauri | Blocking pipe read, no timeout, on the UI thread |
| R3 | medium | ipc | No frame-size limit on the IPC reader |
| R4 | medium | all | Inconsistent lock-poisoning policy → panic cascade |
| R5 | low-med | several | `Regex::new` inside hot loops (HLS: per line) |

**Totals:** 3 blockers · 9 security · 18 correctness · 5 robustness · 14 improvement areas = **49 items**.

---

## 7. Reproduction

```bash
git clone https://github.com/HanzalaBhoraniya/SieveWire && cd SieveWire

# 1) Build blockers — with a toolchain that satisfies the committed lock (>=1.88)
rustup toolchain install 1.92.0 && cargo +1.92.0 check --workspace --exclude sievewire-ui
#   E0433 ruzstd::decoding::StreamingDecoder   (pipeline.rs:149)
#   E0277 IpNet: Serialize/Deserialize ×12     (config.rs:44..57, split.rs:25,29)
#   E0506 cannot assign to result.status        (matcher.rs:503)
# Fix the first two and the third appears; fix all three and: 0 errors, 82 tests pass.

# 2) Runtime bugs — drop the probe files in and run them
cp repro/filter_audit_probe.rs   crates/sievewire-filter/tests/
cp repro/filter_audit_probe2.rs  crates/sievewire-filter/tests/
cp repro/tunnel_secret_probe.rs  crates/sievewire-tunnel/tests/   # needs serde_json dev-dep
cargo +1.92.0 test -p sievewire-filter --test filter_audit_probe -- --nocapture
cargo +1.92.0 test -p sievewire-filter --test filter_audit_probe2 -- --nocapture
cargo +1.92.0 test -p sievewire-tunnel --test tunnel_secret_probe -- --nocapture
```

Observed output (abridged):

```
denyallow: api.tracker.com status=Blocked      <-- S2
denyallow: tracker.com     status=NotFound
lowercase host -> Blocked
UPPERCASE host -> NotFound                     <-- S1
regex alternation match -> NotFound            <-- C1
panicked at matcher.rs:753: start byte index 11 is not a char boundary   <-- S3
JSON  = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="                    <-- S4
```

Frontend (clean, for reference):
```bash
npm ci && npx tsc --noEmit && npx vite build    # both succeed
```

---

## 8. Notes for whoever picks this up

* **Do §1 first.** You cannot test, benchmark or ship anything until `cargo check` is green, and the CI "Rust Workspace Check & Tests" job cannot have been passing.
* **S1/S2/S3 are the reputation bugs.** They are all in `matcher.rs`, all reachable from ordinary browsing, and all invisible without the specific test cases in `repro/`. Fix them together with a matcher test matrix (host case × denyallow × non-ASCII × regex) before touching anything else.
* **C6 is the honesty bug.** A privacy tool must never report "paused" while it keeps filtering, or "excluded" while it keeps blocking.
* Prefer *removing* dead/placeholder code (S8's fake ID, I11's stubs, C6's write-only sets) over leaving it to look implemented — several findings here are only dangerous because something *looks* done.
* Keep the tests from `repro/` in the repo when you fix these. Every one of them fails today and passes after the fix.

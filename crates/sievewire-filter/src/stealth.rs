//! Stealth Mode privacy header mutator and script query builder (`specs/04` §4.5).
//!
//! Clean-room defaults:
//! - `custom_ip` defaults to empty `""` (NO hardcoded public IP address!)
//! - All 10 `Sec-Ch-Ua*` Client Hint headers are stripped/replaced when `hide_user_agent` is active
//! - Verified `Trident/` UA DNT suppression quirk (`DNT: 1` skipped, `Sec-GPC: 1` still sent)
//! - All 15 `AppliedStealthmodeOption` flags accounted for.

use sievewire_core::{modified_meta_reason, stealth_option};

/// Exact 10 `Sec-Ch-Ua*` Client Hint headers (`specs/04` §4.5 §2.3).
pub const SEC_CH_UA_HEADERS: [&str; 10] = [
    "Sec-Ch-Ua",
    "Sec-Ch-Ua-Arch",
    "Sec-Ch-Ua-Bitness",
    "Sec-Ch-Ua-Full-Version",
    "Sec-Ch-Ua-Full-Version-List",
    "Sec-Ch-Ua-Mobile",
    "Sec-Ch-Ua-Model",
    "Sec-Ch-Ua-Platform",
    "Sec-Ch-Ua-Platform-Version",
    "Sec-Ch-Ua-Wow64",
];

/// Configuration for SieveWire Stealth Mode (`AGProxyStealthmodeConfig`).
#[derive(Debug, Clone, Default)]
pub struct StealthConfig {
    pub enabled: bool,
    pub block_third_party_cookies: bool,
    pub block_third_party_cookies_min: i32,
    pub block_first_party_cookies: bool,
    pub block_first_party_cookies_min: i32,
    pub disable_third_party_cache: bool,
    pub remove_x_client_data_header: bool,
    pub send_do_not_track_signals: bool,
    pub hide_ip: bool,
    /// Defaults blank — user supplies an explicit IPv4/IPv6 address if desired.
    pub custom_ip: String,
    pub block_third_party_authorization: bool,
    pub hide_search_queries: bool,
    pub remove_referrer_from_third_party_requests: bool,
    pub custom_referrer: String,
    pub hide_user_agent: bool,
    pub custom_user_agent: String,
    pub prevent_webrtc_ip_leak: bool,
    pub block_browser_push_api: bool,
    pub block_browser_location_api: bool,
    pub block_browser_flash: bool,
    pub block_browser_java: bool,
    pub anti_dpi_enabled: bool,
}

/// Result flags returned after processing a request or response.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StealthOutcome {
    pub applied_options: u32,
    pub modified_meta_bits: u32,
}

/// Returns true if `DNT: 1` should be suppressed for legacy `Trident/` User-Agents
/// (`specs/04` §4.5 §8 — `Sec-GPC: 1` is still sent).
pub fn is_dnt_suppressed_ua(ua: &str) -> bool {
    ua.contains("Trident/")
}

fn set_header(headers: &mut Vec<(String, String)>, name: &str, value: String) {
    if let Some(entry) = headers.iter_mut().find(|(k, _)| k.eq_ignore_ascii_case(name)) {
        entry.1 = value;
    } else {
        headers.push((name.to_string(), value));
    }
}

fn remove_header(headers: &mut Vec<(String, String)>, name: &str) -> bool {
    let before = headers.len();
    headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
    headers.len() != before
}

fn get_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// Minimal parsed CH-UA metadata derived from a spoofed User-Agent string.
struct ParsedChUa<'a> {
    brands: &'a str,
    mobile: &'a str,
    platform: &'a str,
}

fn derive_ch_ua(ua: &str) -> Option<ParsedChUa<'static>> {
    if ua.is_empty() {
        return None;
    }
    let platform = if ua.contains("Windows") {
        "\"Windows\""
    } else if ua.contains("Macintosh") || ua.contains("Mac OS X") {
        "\"macOS\""
    } else if ua.contains("Linux") {
        "\"Linux\""
    } else {
        "\"Unknown\""
    };
    let mobile = if ua.contains("Mobile") || ua.contains("Android") {
        "?1"
    } else {
        "?0"
    };
    Some(ParsedChUa {
        brands: "\"Not_A Brand\";v=\"99\"",
        mobile,
        platform,
    })
}

/// Mutates outgoing HTTP request headers according to `StealthConfig`.
pub fn process_http_request(
    cfg: &StealthConfig,
    headers: &mut Vec<(String, String)>,
    is_third_party: bool,
    request_origin: Option<&str>,
    is_search_query: bool,
    allow_3p_cookie_exempt: bool,
) -> StealthOutcome {
    let mut out = StealthOutcome::default();
    if !cfg.enabled {
        return out;
    }

    // 1. Hide IP — ONLY emits headers if user configured a non-empty IP (no hardcoded IP!)
    if cfg.hide_ip && !cfg.custom_ip.trim().is_empty() {
        let ip = cfg.custom_ip.trim().to_string();
        set_header(headers, "X-Forwarded-For", ip.clone());
        set_header(headers, "X-Real-Ip", ip);
        out.applied_options |= stealth_option::ASMO_HIDE_IP;
        out.modified_meta_bits |= modified_meta_reason::MMR_STEALTHMODE;
    }

    // 2. Hide User-Agent + strip/sync all 10 Sec-Ch-Ua* Client Hint headers
    if cfg.hide_user_agent {
        let spoofed = if cfg.custom_user_agent.trim().is_empty() {
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
        } else {
            cfg.custom_user_agent.trim()
        };
        let ch = derive_ch_ua(spoofed);
        for h in SEC_CH_UA_HEADERS {
            if remove_header(headers, h) {
                if let Some(ref parsed) = ch {
                    match h {
                        "Sec-Ch-Ua" => set_header(headers, h, parsed.brands.to_string()),
                        "Sec-Ch-Ua-Mobile" => set_header(headers, h, parsed.mobile.to_string()),
                        "Sec-Ch-Ua-Platform" => set_header(headers, h, parsed.platform.to_string()),
                        _ => {}
                    }
                }
            }
        }
        set_header(headers, "User-Agent", spoofed.to_string());
        out.applied_options |= stealth_option::ASMO_HIDE_USER_AGENT;
        out.modified_meta_bits |= modified_meta_reason::MMR_STEALTHMODE;
    }

    // 3. Send DNT: 1 (skipped on Trident/ UA) & Sec-GPC: 1
    if cfg.send_do_not_track_signals {
        let ua = get_header(headers, "User-Agent").unwrap_or("");
        if !is_dnt_suppressed_ua(ua) {
            set_header(headers, "DNT", "1".to_string());
        }
        set_header(headers, "Sec-GPC", "1".to_string());
        out.applied_options |= stealth_option::ASMO_SEND_DO_NOT_TRACK_SIGNALS;
        out.modified_meta_bits |= modified_meta_reason::MMR_STEALTHMODE;
    }

    // 4. First-party cookie clamp (ttl == 0 removes all "Cookie" headers)
    if cfg.block_first_party_cookies && !is_third_party {
        if clamp_request_cookies(headers, cfg.block_first_party_cookies_min) {
            out.applied_options |= stealth_option::ASMO_BLOCK_FIRST_PARTY_COOKIES;
            out.modified_meta_bits |= modified_meta_reason::MMR_STEALTHMODE;
        }
    }

    // 5. Strip X-Client-Data
    if cfg.remove_x_client_data_header && remove_header(headers, "X-Client-Data") {
        out.applied_options |= stealth_option::ASMO_REMOVE_XCLIENT_DATA_HEADER;
        out.modified_meta_bits |= modified_meta_reason::MMR_STEALTHMODE;
    }

    // 6. Hide Referer (3p requests or search query leaks)
    let hide_ref = (is_third_party && cfg.remove_referrer_from_third_party_requests)
        || (is_search_query && cfg.hide_search_queries);
    if hide_ref {
        if !cfg.custom_referrer.trim().is_empty() {
            set_header(headers, "referer", cfg.custom_referrer.trim().to_string());
        } else if let Some(origin) = request_origin {
            set_header(headers, "referer", origin.to_string());
        } else {
            remove_header(headers, "referer");
        }
        out.applied_options |= stealth_option::ASMO_HIDE_REFERRER;
        out.modified_meta_bits |= modified_meta_reason::MMR_STEALTHMODE;
    }

    // 7. Third-party-only protections
    if is_third_party {
        if cfg.block_third_party_cookies && !allow_3p_cookie_exempt {
            if clamp_request_cookies(headers, cfg.block_third_party_cookies_min) {
                out.applied_options |= stealth_option::ASMO_BLOCK_THIRD_PARTY_COOKIES;
                out.modified_meta_bits |= modified_meta_reason::MMR_STEALTHMODE;
            }
        }
        if cfg.disable_third_party_cache && remove_header(headers, "If-None-Match") {
            out.applied_options |= stealth_option::ASMO_DISABLE_THIRD_PARTY_CACHE;
            out.modified_meta_bits |= modified_meta_reason::MMR_STEALTHMODE;
        }
        if cfg.block_third_party_authorization && remove_header(headers, "Authorization") {
            out.applied_options |= stealth_option::ASMO_BLOCK_THIRD_PARTY_AUTHORIZATION;
            out.modified_meta_bits |= modified_meta_reason::MMR_STEALTHMODE;
        }
    }

    if cfg.anti_dpi_enabled {
        out.applied_options |= stealth_option::ASMO_ANTI_DPI;
    }

    out
}

/// Mutates incoming HTTP response headers (`Set-Cookie` TTL clamping & 3p `ETag` strip).
pub fn process_http_response(
    cfg: &StealthConfig,
    headers: &mut Vec<(String, String)>,
    is_third_party: bool,
    allow_3p_cookie_exempt: bool,
) -> StealthOutcome {
    let mut out = StealthOutcome::default();
    if !cfg.enabled {
        return out;
    }

    if cfg.block_first_party_cookies && !is_third_party {
        if clamp_response_cookies(headers, cfg.block_first_party_cookies_min) {
            out.applied_options |= stealth_option::ASMO_BLOCK_FIRST_PARTY_COOKIES;
            out.modified_meta_bits |= modified_meta_reason::MMR_STEALTHMODE;
        }
    }

    if is_third_party {
        if cfg.block_third_party_cookies && !allow_3p_cookie_exempt {
            if clamp_response_cookies(headers, cfg.block_third_party_cookies_min) {
                out.applied_options |= stealth_option::ASMO_BLOCK_THIRD_PARTY_COOKIES;
                out.modified_meta_bits |= modified_meta_reason::MMR_STEALTHMODE;
            }
        }
        if cfg.disable_third_party_cache && remove_header(headers, "ETag") {
            out.applied_options |= stealth_option::ASMO_DISABLE_THIRD_PARTY_CACHE;
            out.modified_meta_bits |= modified_meta_reason::MMR_STEALTHMODE;
        }
    }

    out
}

/// Removes `"Cookie"` headers when request cookie clamping is active with TTL == 0.
fn clamp_request_cookies(headers: &mut Vec<(String, String)>, ttl_minutes: i32) -> bool {
    if ttl_minutes <= 0 {
        return remove_header(headers, "Cookie");
    }
    false
}

/// Clamps `Set-Cookie` `Max-Age` to `ttl_minutes * 60`, modifying headers only when at least one
/// cookie actually shrinks (specs/04 §4.5 §8).
fn clamp_response_cookies(headers: &mut Vec<(String, String)>, ttl_minutes: i32) -> bool {
    let target_sec = ttl_minutes.max(0) as i64 * 60;
    let mut changed = false;

    for (name, val) in headers.iter_mut() {
        if !name.eq_ignore_ascii_case("Set-Cookie") {
            continue;
        }
        let mut parts: Vec<String> = val
            .split(';')
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        if parts.is_empty() {
            continue;
        }
        let cur_max_age = parts.iter().find_map(|p| {
            p.to_ascii_lowercase()
                .strip_prefix("max-age=")
                .and_then(|v| v.trim().parse::<i64>().ok())
        });
        let needs_clamp = match cur_max_age {
            Some(cur) => cur > target_sec,
            None => true,
        };
        if needs_clamp {
            parts.retain(|p| {
                let l = p.to_ascii_lowercase();
                !l.starts_with("max-age=") && !l.starts_with("expires=")
            });
            parts.push(format!("Max-Age={target_sec}"));
            *val = parts.join("; ");
            changed = true;
        }
    }

    changed
}

/// Builds the compact content-script Stealth Mode query string (`specs/04` §4.5 §2.4):
/// `stealth=0|1`, `st-ua`, `st-ch-*`, `st-wrtc`, `st-push`, `st-loc`, `st-flash`, `st-java`,
/// `st-ref`, `st-dnt`, `st-1pcttl`.
pub fn build_script_query(cfg: &StealthConfig, is_third_party: bool) -> String {
    if !cfg.enabled {
        return "stealth=0".to_string();
    }

    let mut tokens: Vec<String> = Vec::new();
    if cfg.hide_user_agent {
        if !cfg.custom_user_agent.trim().is_empty() {
            let ua = cfg.custom_user_agent.trim();
            tokens.push(format!("st-ua={}", url_encode(ua)));
            if let Some(ch) = derive_ch_ua(ua) {
                tokens.push(format!("st-ch-brands={}", url_encode(ch.brands)));
                tokens.push(format!("st-ch-mobile={}", if ch.mobile == "?0" { "false" } else { "true" }));
                tokens.push(format!("st-ch-platform={}", url_encode(ch.platform)));
            }
        }
    }
    if cfg.prevent_webrtc_ip_leak {
        tokens.push("st-wrtc".to_string());
    }
    if cfg.block_browser_push_api {
        tokens.push("st-push".to_string());
    }
    if cfg.block_browser_location_api {
        tokens.push("st-loc".to_string());
    }
    if cfg.block_browser_flash {
        tokens.push("st-flash".to_string());
    }
    if cfg.block_browser_java {
        tokens.push("st-java".to_string());
    }
    if !is_third_party && cfg.hide_search_queries && !cfg.custom_referrer.trim().is_empty() {
        tokens.push(format!("st-ref={}", url_encode(cfg.custom_referrer.trim())));
    }
    if cfg.send_do_not_track_signals {
        tokens.push("st-dnt".to_string());
    }
    if cfg.block_first_party_cookies {
        tokens.push(format!("st-1pcttl={}", cfg.block_first_party_cookies_min.max(0)));
    }

    if tokens.is_empty() {
        "stealth=0".to_string()
    } else {
        format!("stealth=1&{}", tokens.join("&"))
    }
}

fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

//! SieveWire Content Filtering Engine (`sievewire-filter`).
//! Implements URL/network matching, header/param/cookie modifiers, streaming HTML & cosmetics,
//! content body editors (`$replace`/`$jsonprune`/`$xmlprune`/`$hls`), Stealth Mode,
//! Parental Control/SafeBrowsing V2, and Userscripts + `gm_values` SQLite store (`specs/04`).

pub mod content_editors;
pub mod html_cosmetics;
pub mod matcher;
pub mod modifiers;
pub mod parental_sb;
pub mod stealth;
pub mod userscripts;

pub use content_editors::{
    apply_hls, apply_jsonprune, apply_replace_rules, apply_xmlprune, compile_replace_rule,
    is_hls_playlist, parse_scriptlet_call, EditorError, ReplaceRule, ScriptletCall,
    ScriptletRegistry, HLS_MAGIC_HEADERS,
};
pub use html_cosmetics::{
    apply_html_rules, collect_cosmetic_payload, element_attrs_match, extract_element_resource_url,
    parse_html_rule, CosmeticPayload, HtmlFilterRule, HtmlRuleError, COLLAPSIBLE_TAGS,
};
pub use matcher::{
    djb2_xor_hash, parse_rule, request_type, rule_flag, MatchRequest, MatchResult, MatchStatus,
    ParsedRule, RedirectRegistry, RedirectResource, ResultRuleType, RuleError, UrlMatcher,
    RESULT_RULE_TYPE_COUNT,
};
pub use modifiers::{
    apply_cookie_request, apply_cookie_response, apply_csp_header, apply_permissions_header,
    apply_referrerpolicy_header, apply_removeheader, apply_removeparam, apply_urltransform,
    is_allowed_removeheader_name, parse_cookie_rule, parse_removeheader, parse_removeparam,
    validate_csp_header, CookieRule, CookieSameSite, HeaderMessageKind, ModifierError,
    RemoveHeaderRule, RemoveParamRule, FORBIDDEN_REMOVEHEADER_NAMES,
};
pub use parental_sb::{
    apply_safe_search, check_safebrowsing, evaluate_parental_domain, hash_parental_password,
    is_blocked_executable_download, verify_parental_password, DomainCheckStatus,
    ParentalControlConfig, ParentalDecision, SafeBrowsingProvider, SafeBrowsingResult,
    SafeSearchKind, SafeSearchOutcome, BLOCKED_EXECUTABLE_EXTENSIONS, SAFE_SEARCH_PATTERNS,
};
pub use stealth::{
    build_script_query, is_dnt_suppressed_ua, process_http_request, process_http_response,
    StealthConfig, StealthOutcome, SEC_CH_UA_HEADERS,
};
pub use userscripts::{
    filter_xhr_request_headers, is_connect_allowed, is_route_granted, parse_userscript_metadata,
    sign_userscript_token, strip_xhr_cors_response_headers, userscript_matches_url,
    verify_userscript_token, GmResult, GmStorage, UserscriptError, UserscriptMeta,
    FORBIDDEN_XHR_HEADERS, FORBIDDEN_XHR_PREFIXES, GM_VALUES_DDL, GM_XHR_DEFAULT_TIMEOUT_SECS,
    ROUTE_GRANT_MAP, STRIPPED_CORS_RESPONSE_HEADERS, SUPPORTED_DIRECTIVES,
};

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use sievewire_core::{modified_content_reason, modified_meta_reason, parental_action, stealth_option};

    // -----------------------------------------------------------------------
    // 4.1 Matcher
    // -----------------------------------------------------------------------

    #[test]
    fn trusted_only_gate_and_badfilter_two_tier() {
        let matcher = UrlMatcher::default();
        // Untrusted filter cannot use $removeparam (0x08680020)
        assert_eq!(
            matcher.add_rule("||example.com^$removeparam=utm_source", 1, false),
            Err(RuleError::TrustedModifierRequired)
        );
        assert!(matcher
            .add_rule("||example.com^$removeparam=utm_source", 1, true)
            .is_ok());

        // Uppercase $method rejected
        assert!(matches!(
            matcher.add_rule("||x.com^$method=GET", 1, false),
            Err(RuleError::UppercaseMethod(_))
        ));

        // Bare $stealth requires @@
        assert!(matches!(
            matcher.add_rule("||x.com^$stealth", 1, false),
            Err(RuleError::WhitelistOnly("stealth"))
        ));

        // Domain-reordered $badfilter cancels original rule
        matcher
            .add_rule("||a.com^$domain=x.com|y.com", 1, false)
            .unwrap();
        let req = MatchRequest {
            url: "https://a.com/ad.js",
            referrer: Some("https://x.com/page"),
            method: "get",
            req_type: request_type::SCRIPT,
        };
        assert_eq!(matcher.match_request(&req).status, MatchStatus::Blocked);

        matcher
            .add_rule("||a.com^$domain=y.com|x.com,badfilter", 2, false)
            .unwrap();
        assert_eq!(matcher.match_request(&req).status, MatchStatus::NotFound);
    }

    #[test]
    fn matcher_handles_case_denyallow_utf8_and_regex_alternation() {
        // S1: Uppercase/mixed-case host must still match.
        let m_case = UrlMatcher::default();
        m_case.add_rule("||tracker.com^", 1, false).unwrap();
        let req_upper = MatchRequest {
            url: "https://TRACKER.com/pixel.js",
            referrer: None,
            method: "get",
            req_type: request_type::SCRIPT,
        };
        assert_eq!(m_case.match_request(&req_upper).status, MatchStatus::Blocked);

        // S2: $denyallow exempts listed hosts (and their subdomains) and blocks others.
        let m_da = UrlMatcher::default();
        m_da.add_rule("||tracker.com^$denyallow=api.tracker.com", 1, false)
            .unwrap();
        let req_exempt = MatchRequest {
            url: "https://api.tracker.com/v1",
            referrer: None,
            method: "get",
            req_type: request_type::XHR,
        };
        let req_sub_exempt = MatchRequest {
            url: "https://edge.api.tracker.com/v1",
            referrer: None,
            method: "get",
            req_type: request_type::XHR,
        };
        let req_blocked = MatchRequest {
            url: "https://tracker.com/track.js",
            referrer: None,
            method: "get",
            req_type: request_type::SCRIPT,
        };
        assert_eq!(m_da.match_request(&req_exempt).status, MatchStatus::NotFound);
        assert_eq!(
            m_da.match_request(&req_sub_exempt).status,
            MatchStatus::NotFound
        );
        assert_eq!(m_da.match_request(&req_blocked).status, MatchStatus::Blocked);

        // S3: Non-ASCII URLs with ^-separator rules must never panic or poison the lock.
        let m_utf8 = UrlMatcher::default();
        m_utf8.add_rule("abc^def", 1, false).unwrap();
        let req_utf8 = MatchRequest {
            url: "https://exämple.com/zzzabc/def",
            referrer: None,
            method: "get",
            req_type: request_type::OTHER,
        };
        assert_eq!(m_utf8.match_request(&req_utf8).status, MatchStatus::Blocked);

        // C1: Regex alternations must not be pruned by a bogus literal shortcut.
        let m_re = UrlMatcher::default();
        m_re.add_rule("/foo|zzzzzads/", 1, false).unwrap();
        let req_re = MatchRequest {
            url: "https://example.org/foobar.js",
            referrer: None,
            method: "get",
            req_type: request_type::SCRIPT,
        };
        assert_eq!(m_re.match_request(&req_re).status, MatchStatus::Blocked);
    }

    #[test]
    fn modifier_whitelists_csp_trailing_semicolon_and_safesearch_anchor() {
        // C2: Plain @@ $removeheader whitelist must exempt matching headers.
        let rh_bl = parse_removeheader(Some("response:x-analytics"), false, false).unwrap();
        let rh_wl = parse_removeheader(Some("response:x-analytics"), true, false).unwrap();
        let mut headers = vec![("X-Analytics".to_string(), "1".to_string())];
        let (bits, removed) =
            apply_removeheader(&mut headers, &[rh_bl, rh_wl], HeaderMessageKind::Response);
        assert_eq!(bits, 0);
        assert!(removed.is_empty());
        assert_eq!(headers.len(), 1);

        // C3: Plain @@ $removeparam whitelist must protect matching parameters.
        let rp_bl = parse_removeparam(Some("token"), false, false).unwrap();
        let rp_wl = parse_removeparam(Some("token"), true, false).unwrap();
        let (url_out, rp_bits, rp_removed) =
            apply_removeparam("https://example.org/?token=abc", &[rp_bl, rp_wl]);
        assert_eq!(url_out, "https://example.org/?token=abc");
        assert_eq!(rp_bits, 0);
        assert!(rp_removed.is_empty());

        // C17: Cookie Expires header shorter than rule Max-Age must NOT be extended.
        let now = Utc::now();
        let soon = (now + chrono::Duration::seconds(30)).to_rfc2822();
        let c_long = parse_cookie_rule(Some("sid;maxAge=3600"), false, false).unwrap();
        assert!(apply_cookie_response(&format!("sid=1; Expires={soon}"), &[c_long], now).is_none());

        // I8: Trailing semicolon in CSP header must be accepted.
        assert!(validate_csp_header("default-src 'self';").is_ok());

        // I9: Unrelated host containing "google.com/search" in query must NOT trigger SafeSearch.
        let unrelated = apply_safe_search("https://evil.example/?next=google.com/search?q=cat");
        assert_eq!(unrelated.action_bits, 0);
    }

    // -----------------------------------------------------------------------
    // 4.2 Modifiers
    // -----------------------------------------------------------------------

    #[test]
    fn removeheader_enforces_41_header_denylist() {
        assert_eq!(FORBIDDEN_REMOVEHEADER_NAMES.len(), 41);
        assert!(matches!(
            parse_removeheader(Some("content-security-policy"), false, false),
            Err(ModifierError::ForbiddenHeader(_))
        ));
        assert!(matches!(
            parse_removeheader(Some("x-powered-by"), false, false),
            Err(ModifierError::ForbiddenHeader(_))
        ));
        assert!(matches!(
            parse_removeheader(None, false, false),
            Err(ModifierError::EmptyRemoveHeader)
        ));
        assert!(parse_removeheader(None, true, false).is_ok());

        let rule = parse_removeheader(Some("request:x-tracking-id"), false, false).unwrap();
        assert_eq!(rule.kind, HeaderMessageKind::Request);
        let mut headers = vec![
            ("X-Tracking-Id".to_string(), "abc".to_string()),
            ("Accept".to_string(), "*/*".to_string()),
        ];
        let (bits, removed) = apply_removeheader(&mut headers, &[rule], HeaderMessageKind::Request);
        assert_eq!(bits, modified_meta_reason::MMR_REMOVEHEADER_RULE);
        assert_eq!(removed, vec!["x-tracking-id"]);
        assert_eq!(headers.len(), 1);
    }

    #[test]
    fn removeparam_and_cookie_lifetime_clamp() {
        let rp = parse_removeparam(Some("utm_source"), false, false).unwrap();
        let (rewritten, bits, removed) =
            apply_removeparam("https://example.com/p?utm_source=x&id=42", &[rp]);
        assert_eq!(rewritten, "https://example.com/p?id=42");
        assert_eq!(bits, modified_meta_reason::MMR_REMOVEPARAM_RULE);
        assert_eq!(removed, vec!["utm_source"]);

        let c_clamp = parse_cookie_rule(Some("sid;maxAge=60;sameSite=Lax"), false, false).unwrap();
        let modified = apply_cookie_response("sid=1; Max-Age=3600", &[c_clamp.clone()], Utc::now())
            .expect("should clamp");
        assert!(modified.contains("Max-Age=60"));
        assert!(modified.contains("SameSite=lax"));

        // Shorter existing lifetime must NOT be extended
        let c_long = parse_cookie_rule(Some("sid;maxAge=3600"), false, false).unwrap();
        assert!(apply_cookie_response("sid=1; Max-Age=60", &[c_long], Utc::now()).is_none());

        // Invalid sameSite rejected
        assert!(parse_cookie_rule(Some("sid;sameSite=none"), false, false).is_err());

        // Modifying whitelist rule is NOT a pure whitelist
        let wl_mod = parse_cookie_rule(Some("sid;maxAge=60"), true, false).unwrap();
        assert!(!wl_mod.is_pure_whitelist());
    }

    // -----------------------------------------------------------------------
    // 4.3 HTML & Cosmetics
    // -----------------------------------------------------------------------

    #[test]
    fn html_rules_and_cosmetic_collection() {
        assert_eq!(COLLAPSIBLE_TAGS.len(), 10);
        assert!(matches!(
            parse_html_rule("$$div[min-length=\"100\"][max-length=\"50\"]"),
            Err(HtmlRuleError::InvalidLengthBounds { .. })
        ));
        assert!(matches!(
            parse_html_rule("$$div[tag-content=\"foo\"] > span"),
            Err(HtmlRuleError::PseudoForbiddenOnParent(_))
        ));

        let rule = parse_html_rule("$$div[class=\"ad-banner\"]").unwrap();
        let (out, bits, _) =
            apply_html_rules("<html><body><div class=\"ad-banner\">ad</div><p>ok</p></body></html>", &[rule])
                .unwrap();
        assert_eq!(bits, modified_content_reason::MCR_HTML_ELEM_REMOVED);
        assert!(!out.contains("ad-banner"));
        assert!(out.contains("<p>ok</p>"));

        let cosmetics = collect_cosmetic_payload(
            &["##.global-ad", "example.com##.local-ad", "example.com#@#.global-ad"],
            "sub.example.com",
        );
        assert_eq!(cosmetics.common_css, "");
        assert!(cosmetics.specific_css.contains(".local-ad"));
        assert_eq!(cosmetics.content_reason_bits, modified_content_reason::MCR_COSMETIC_RULE);
    }

    // -----------------------------------------------------------------------
    // 4.4 Content Editors ($replace, $jsonprune, $xmlprune, $hls, scriptlets)
    // -----------------------------------------------------------------------

    #[test]
    fn replace_jsonprune_xmlprune_hls_and_scriptlets() {
        assert!(matches!(
            compile_replace_rule("/foo/bar/g"),
            Err(EditorError::UnknownRegexFlag('g'))
        ));
        assert!(matches!(
            compile_replace_rule("/foo/bar/ii"),
            Err(EditorError::DuplicateRegexFlag('i'))
        ));
        let rep = compile_replace_rule("/café/tea/i").unwrap();
        let (r_out, r_bits) = apply_replace_rules("Hot CAFÉ!", &[rep]);
        assert_eq!(r_out, "Hot tea!");
        assert_eq!(r_bits, modified_content_reason::MCR_REPLACE_RULE);

        // $jsonprune
        let (j_out, j_bits) =
            apply_jsonprune(r#"{"keep":1,"ads":{"banner":true},"items":[{"ad":1,"ok":2}]}"#, &["ads", "items.*.ad"])
                .unwrap();
        assert_eq!(j_bits, modified_content_reason::MCR_JSONPRUNE_RULE);
        assert!(!j_out.contains("banner"));
        assert!(j_out.contains("\"ok\":2"));

        // $xmlprune with UTF-8 BOM
        let bom_xml = b"\xEF\xBB\xBF<VAST><Ad id=\"1\"><Creative/></Ad><Content>ok</Content></VAST>";
        let (x_out, x_bits) = apply_xmlprune(bom_xml, &["//Ad"]).unwrap();
        let x_str = String::from_utf8(x_out).unwrap();
        assert_eq!(x_bits, modified_content_reason::MCR_XMLPRUNE_RULE);
        assert!(!x_str.contains("<Ad"));
        assert!(x_str.contains("<Content>ok</Content>"));

        // $hls magic gate
        let (_, non_hls_bits) = apply_hls("hello world", &["ad.ts"]);
        assert_eq!(non_hls_bits, 0);
        let m3u = "#EXTM3U\n#EXTINF:5,\nad-segment.ts\n#EXTINF:10,\nmain.ts";
        let (hls_out, hls_bits) = apply_hls(m3u, &["ad-segment.ts"]);
        assert_eq!(hls_bits, modified_content_reason::MCR_HLS_RULE);
        assert!(!hls_out.contains("ad-segment.ts"));
        assert!(hls_out.contains("main.ts"));

        // Scriptlet quote mismatch rejection
        assert!(parse_scriptlet_call("#%#//scriptlet('set-constant', \"x\")").is_err());
        let call = parse_scriptlet_call("#%#//scriptlet('noop', 'a')").unwrap();
        assert_eq!(call.name, "noop");
        assert_eq!(call.args, vec!["a"]);
    }

    // -----------------------------------------------------------------------
    // 4.5 Stealth Mode, Parental Control & SafeBrowsing
    // -----------------------------------------------------------------------

    #[test]
    fn stealth_sec_ch_ua_strip_blank_ip_and_trident_dnt_quirk() {
        assert_eq!(SEC_CH_UA_HEADERS.len(), 10);
        let cfg = StealthConfig {
            enabled: true,
            hide_ip: true,
            custom_ip: String::new(), // blank default — must NOT inject any hardcoded IP
            hide_user_agent: true,
            custom_user_agent: String::new(),
            send_do_not_track_signals: true,
            disable_third_party_cache: true,
            block_first_party_cookies: true,
            block_first_party_cookies_min: 60,
            ..Default::default()
        };

        let mut headers = vec![
            ("User-Agent".to_string(), "Mozilla/5.0 (compatible; MSIE 10.0; Trident/6.0)".to_string()),
            ("Sec-Ch-Ua-Platform".to_string(), "\"Windows\"".to_string()),
            ("Sec-Ch-Ua-Arch".to_string(), "\"x86\"".to_string()),
            ("If-None-Match".to_string(), "\"etag1\"".to_string()),
        ];

        // First test Trident/ DNT quirk directly
        assert!(is_dnt_suppressed_ua("Mozilla/5.0 (Windows NT 6.1; Trident/7.0; rv:11.0)"));
        let mut trident_headers = vec![(
            "User-Agent".to_string(),
            "Mozilla/5.0 (Windows NT 6.1; Trident/7.0; rv:11.0)".to_string(),
        )];
        let dnt_cfg = StealthConfig {
            enabled: true,
            send_do_not_track_signals: true,
            ..Default::default()
        };
        process_http_request(&dnt_cfg, &mut trident_headers, false, None, false, false);
        assert!(trident_headers.iter().all(|(k, _)| !k.eq_ignore_ascii_case("DNT")));
        assert!(trident_headers.iter().any(|(k, v)| k == "Sec-GPC" && v == "1"));

        // Now full request test with blank custom_ip + 3p cache + Sec-Ch-Ua* strip
        let out = process_http_request(&cfg, &mut headers, true, None, false, false);
        assert_eq!(out.applied_options & stealth_option::ASMO_HIDE_IP, 0);
        assert!(headers.iter().all(|(k, _)| !k.eq_ignore_ascii_case("X-Forwarded-For")));
        assert!(headers.iter().all(|(k, _)| !k.eq_ignore_ascii_case("Sec-Ch-Ua-Arch")));
        assert!(headers.iter().all(|(k, _)| !k.eq_ignore_ascii_case("If-None-Match")));
        assert_ne!(out.applied_options & stealth_option::ASMO_HIDE_USER_AGENT, 0);
        assert_ne!(out.applied_options & stealth_option::ASMO_DISABLE_THIRD_PARTY_CACHE, 0);

        let q = build_script_query(&cfg, false);
        assert!(q.starts_with("stealth=1"));
        assert!(q.contains("st-1pcttl=60"));
        assert_eq!(
            build_script_query(&StealthConfig { enabled: true, ..Default::default() }, false),
            "stealth=0"
        );
    }

    #[test]
    fn safesearch_all_9_engines_and_parental_argon2_and_safebrowsing() {
        let cases = [
            ("https://www.google.com/search?q=cat", Some("safe=active"), None),
            ("https://yandex.ru/video/search?text=cat", Some("family=1"), None),
            ("https://yandex.ru/search?text=cat", None, Some(("X-Yandex-Family-Search", "yes"))),
            ("https://ya.ru/video/search?text=cat", Some("family=1"), None),
            ("https://ya.ru/search?text=cat", None, Some(("X-Yandex-Family-Search", "yes"))),
            ("https://www.bing.com/search?q=cat", Some("adlt=strict"), None),
            ("https://search.yahoo.com/search?p=cat", Some("vm=r"), None),
            ("https://nova.rambler.ru/search?query=cat", Some("adult=family"), None),
            ("https://www.ask.com/web?q=cat", Some("adt=0"), None),
            ("https://duckduckgo.com/?q=cat", Some("kp=1"), None),
            ("https://www.so.com/s?q=cat", Some("fr=shaonian"), None),
        ];
        assert_eq!(cases.len(), 11);
        for (url, expected_query, expected_header) in cases {
            let res = apply_safe_search(url);
            assert_eq!(res.action_bits, parental_action::EPCA_MODIFIED_BY_SAFE_SEARCH, "failed {url}");
            if let Some(q) = expected_query {
                assert!(res.url.contains(q), "expected {q} in {}", res.url);
            }
            if let Some((hk, hv)) = expected_header {
                assert_eq!(res.added_headers, vec![(hk.to_string(), hv.to_string())]);
            }
        }

        // Fixed .scr extension check
        assert!(is_blocked_executable_download("https://dl.example.com/setup.exe"));
        assert!(is_blocked_executable_download("https://dl.example.com/screen.scr"));
        assert!(!is_blocked_executable_download("https://dl.example.com/image.png"));

        // Precedence: whitelist > blacklist > adult check
        let mut pc = ParentalControlConfig {
            enabled: true,
            block_adult_websites: true,
            ..Default::default()
        };
        pc.whitelist.insert("example.com".to_string());
        pc.blacklist.insert("example.com".to_string());
        assert!(!evaluate_parental_domain(&pc, "example.com", DomainCheckStatus::Blocked).blocked);
        assert!(evaluate_parental_domain(&pc, "bad.org", DomainCheckStatus::Blocked).blocked);

        // Argon2 salted hash verification
        let hash = hash_parental_password("sieve-secret-123").unwrap();
        assert!(!hash.contains("sieve-secret-123"));
        assert!(verify_parental_password("sieve-secret-123", &hash));
        assert!(!verify_parental_password("wrong", &hash));

        // SafeBrowsing fail-open & self-domain bypass
        struct FailProvider;
        impl SafeBrowsingProvider for FailProvider {
            fn browsing_security_domain(&self) -> &str {
                "sb.sievewire.org"
            }
            fn check_domain(&self, _host: &str, _cache_only: bool) -> DomainCheckStatus {
                DomainCheckStatus::Fail
            }
        }
        let prov = FailProvider;
        assert_eq!(check_safebrowsing(&prov, "sb.sievewire.org", false), SafeBrowsingResult::Pass);
        assert_eq!(check_safebrowsing(&prov, "any.example.com", false), SafeBrowsingResult::Pass);
    }

    // -----------------------------------------------------------------------
    // 4.6 Userscripts, gm_values & HMAC-SHA256 ust tokens
    // -----------------------------------------------------------------------

    #[test]
    fn userscripts_exclude_veto_xhr_headers_gm_values_and_hmac() {
        let meta = parse_userscript_metadata(
            "// ==UserScript==\n\
             // @name Test Script\n\
             // @version 1.0\n\
             // @match https://a.com/*\n\
             // @exclude https://a.com/admin/*\n\
             // @grant GM_xmlhttpRequest\n\
             // @connect example.com\n\
             // ==/UserScript==\n",
        );
        assert_eq!(meta.name, "Test Script");
        assert!(userscript_matches_url(&meta, "https://a.com/home"));
        assert!(!userscript_matches_url(&meta, "https://a.com/admin/settings"));
        assert!(is_route_granted(&meta, "gm-xml-http-request"));
        assert!(!is_route_granted(&meta, "gm-set-value"));
        assert!(is_connect_allowed(&meta, "sub.example.com", "a.com"));
        assert!(!is_connect_allowed(&meta, "evil.com", "a.com"));

        // Sec-* and Proxy-* forbidden XHR headers
        let (allowed, stripped) = filter_xhr_request_headers(&[
            ("Sec-Fetch-Mode".to_string(), "cors".to_string()),
            ("Proxy-Authorization".to_string(), "Basic x".to_string()),
            ("DNT".to_string(), "1".to_string()),
            ("X-Custom".to_string(), "ok".to_string()),
        ]);
        assert_eq!(stripped.len(), 3);
        assert_eq!(allowed, vec![("X-Custom".to_string(), "ok".to_string())]);

        let cors_out = strip_xhr_cors_response_headers(&[
            ("Access-Control-Allow-Origin".to_string(), "*".to_string()),
            ("Content-Type".to_string(), "application/json".to_string()),
        ]);
        assert_eq!(cors_out.len(), 1);

        // gm_values 7 CRUD operations
        let gm = GmStorage::open_in_memory().unwrap();
        gm.set_value("s", "k", "v1").unwrap();
        gm.set_value("s", "k", "v2").unwrap();
        assert_eq!(gm.row_count().unwrap(), 1);
        assert_eq!(gm.get_value("s", "k").unwrap(), "v2");
        assert_eq!(gm.list_keys("s").unwrap(), vec!["k"]);
        assert_eq!(gm.list_userscripts().unwrap(), vec!["s"]);
        gm.delete_value("s", "k").unwrap();
        assert!(matches!(gm.get_value("s", "k"), Err(UserscriptError::NoKeyInDb)));

        // HMAC-SHA256 ust verification
        let secret = b"runtime-ephemeral-secret-key";
        let tok = sign_userscript_token(secret, "test_script_v1");
        assert!(verify_userscript_token(secret, "test_script_v1", &tok));
        assert!(!verify_userscript_token(secret, "other_script", &tok));
    }
}

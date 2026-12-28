# AdGuard for Windows — Micro-Phase Reverse Engineering Tracker

> **Workflow Rule:** Work strictly **one tiny micro-phase at a time** (or in parallel across **non-overlapping tracks** per [AGENT_GUIDE.md](file:///D:/Workspace/AdGuard-OSS-RE/AGENT_GUIDE.md)). Claim a row as `[~] Claimed (<agent>)` before starting so parallel agents never duplicate work. A phase moves to `[x] Verified` only when its binary/control-flow evidence is directly observed, edge cases are captured, its clean-room open-source design is written in `specs/`, and any UI/AI Studio contract fields are updated.
>
> **Depth Levels:** `Pending` -> `Surface` (APIs/types/strings mapped) -> `Control Flow` (decompiled logic verified) -> `Spec Ready` (ready for 1:1 clean-room implementation).
> **Multi-Agent & Handoff Guide:** See [AGENT_GUIDE.md](file:///D:/Workspace/AdGuard-OSS-RE/AGENT_GUIDE.md) and self-contained artifacts in [_artifacts/](file:///D:/Workspace/AdGuard-OSS-RE/_artifacts).
> **Out of Scope:** Software licensing, activation keys, trial checks, DRM, telemetry/feedback upload protocols.

## Summary Progress
- **Total Micro-Phases:** `30` (across `7` Tracks)
- **Surface Mapped:** `0` | **Verified & Spec Ready:** `30` | **Remaining Control-Flow Deep Dives:** `0`
- **Next Recommended Phase:** **COMPLETE (`30 / 30` Verified & Spec Ready!)** — ready to begin clean-room open-source implementation.

---

## Track 1 — Kernel Drivers & Packet/Stream Interception
Spec file: [specs/01-drivers-and-interception.md](file:///D:/Workspace/AdGuard-OSS-RE/specs/01-drivers-and-interception.md)

| ID | Micro-Phase | Target Binary / Artifact | Status | Depth | Key Observed Anchors |
|---|---|---|---|---|---|
| `1.1` | WFP Driver Boot, `\Device\CtrlSM_AG_AdBlocker` & IOCTL Table | `adgnetworkwfpdrv.sys`, `AdguardNetLibWfp.dll` | `[x] Verified` | `Spec Ready` | `DriverEntry @ 14000bca0`, `17` IOCTLs (`0x12c800`, `0x220198..0x2201dc`), dual MDL rings (`6.25 MiB` / `256 KiB`), `WinVerifyTrust` SHA-1 pin |
| `1.2` | `Redirect` Mode (`FwpsRedirectHandleCreate0` & Layer Modification) | `adgnetworkwfpdrv.sys`, `AdguardNetLibWfp.dll`, `AdguardCore.dll` | `[x] Verified` | `Spec Ready` | `FUN_140001eb0`/`23f0`/`2a80` (`ALE_CONNECT/BIND_REDIRECT`), `FUN_140009af0`, `nf_completeTCP/UDPConnectRequest`, `SIO_QUERY_WFP_CONNECTION_REDIRECT_CONTEXT (0x980000dd)` + `DAT_180974478` map |
| `1.3` | `OnTheFly` Mode (Stream Cloning, Injection & `nf_postDataAG`) | `adgnetworkwfpdrv.sys`, `AdguardNetLibWfp.dll`, `AdguardCore.dll` | `[x] Verified` | `Spec Ready` | `FwpsCloneStreamData0`, `FwpsStreamInjectAsync0`, `nf_postDataAG` |
| `1.4` | Rule Engine (`nf_addRuleEx` / `NfRulesApi`) & Existing Socket Killer | `AdguardNetLibWfp.dll`, `AGIpHelperClose.dll`, `Adguard.CoreApi.dll` | `[x] Verified` | `Spec Ready` | `CloseSocketsByPid`, `SetTcpEntry6`, `NF_FILTERING_FLAG` |
| `1.5` | AV Conflict Checks & `SockFilter` (`\Device\Afd`) / LSP Architecture | `adgnetworkwfpdrv.sys`, `adgnetworksockdrv.sys`, `inststlib64.dll` | `[x] Verified` | `Spec Ready` | AV `\services\` probe list, `\Device\CtrlNFSock_AG_AdBlocker`, `InstallLsp` |

## Track 2 — Windows Service, WCF IPC & OS Integration
Spec file: [specs/02-service-ipc-and-os-hooks.md](file:///D:/Workspace/AdGuard-OSS-RE/specs/02-service-ipc-and-os-hooks.md)

| ID | Micro-Phase | Target Binary / Artifact | Status | Depth | Key Observed Anchors |
|---|---|---|---|---|---|
| `2.1` | Service Boot, DI Container & Orchestration Lifecycle | `AdguardSvc.exe`, `Adguard.Service.dll`, `Adguard.CoreApi.dll` | `[x] Verified` | `Spec Ready` | `NetworkFilteringService.Start/Stop`, `TinyIoC`, `TinyMessenger` |
| `2.2` | WCF Named Pipe IPC, RPC Contracts & Push Event Bus | `Adguard.Ipc.dll`, `Adguard.Service.dll`, `AdGuard.Utils.dll` | `[x] Verified` | `Spec Ready` | Verified `176` contract RPCs (`156` UI + `17` Host + `3` Comm), `64` `Service*Message` types, `NetDataContractSerializer`, `ServiceOperationContext` routing, `FaultExceptionHelper` wrapper, `EventWaitHandle` pull bus, `LogRecord` (`57` props) |
| `2.3` | Windows Telemetry/Tracking/Recall Registry Blocker | `Adguard.Service.dll`, `Adguard.Commons.dll` | `[x] Verified` | `Spec Ready` | Decoded all `8` HKLM policy/service keys (`DataCollection` x2, `DiagTrack`, `AdvertisingInfo`, `Spynet`, `dmwappushservice`/`svc`, `WindowsAI`), AutoLogger `.etl` wipe, `RegistrySnapshotService` (`{0}-{1}` baseline capture/restore), `sc query/start/stop` commands |
| `2.4` | URI Schemes (`adguard:`), Maintenance CLI, Updater & App/Store Resolution | `Adguard.Tools.exe`, `AdGuard.Updater.dll`, `AdGuard.Launcher.exe`, `Adguard.Service.dll` | `[x] Verified` | `Spec Ready` | Decoded `Adguard.Tools.exe` CLI (`/removeCert`, `/cert_old_uninstall`, `/clean_runouce`, `/drv_cleanup_reboot`, `/runService`, `/stopService`, `/uninstall`), `AdGuard.Launcher.exe` MMF (`Local\AdGuard_MainWindow_Handle_MMF`) + `WM_COPYDATA`, `UriSchemeRegistrationService` (`adguard:` & `sdns:`), `WindowsStoreAppHelper` regex, `SystemProxyResolver`, `UpdateState` (`0..7`) |

## Track 3 — TLS/HTTPS MITM, Protocol Parsing & Anti-DPI (`AdguardCore.dll`)
Spec file: [specs/03-tls-mitm-http-and-antidpi.md](file:///D:/Workspace/AdGuard-OSS-RE/specs/03-tls-mitm-http-and-antidpi.md)

| ID | Micro-Phase | Target Binary / Artifact | Status | Depth | Key Observed Anchors |
|---|---|---|---|---|---|
| `3.1` | Root CA Generation, PEM/Store Installer & EV/CT/OCSP/CRLite Validation | `AdguardCore.dll`, `AdguardCoreTools.dll`, `Adguard.Core.dll` | `[x] Verified` | `Spec Ready` | RSA-2048/20yr `critical,CA:TRUE` CA gen, Windows CryptoAPI (`0x24000`) & NSS `certutil -A -t TCu` (`cert9.db`/`cert8.db`), `26` verify codes, `17` EV OIDs + `evhosts`, CRLite `crlite_query`, CT SCT & OCSP pipeline |
| `3.2` | Proxy Connection Dispatch, NF Handler & Per-App/Domain Exclusions | `AdguardCore.dll` (`AGNFHandler.cpp`, `AGProxyServer.cpp`, `ProxyServerCallbackHandler`) | `[x] Verified` | `Spec Ready` | Dual `[::]`/`0.0.0.0` + `manual_proxy` listeners, `SIO_QUERY_WFP_CONNECTION_REDIRECT_CONTEXT (0x980000dd)` + `GetExtendedTcpTable`, `AGIpReachabilityTester` (`0x40` pending guard), `\x08warp-svc` UDP bypass, `AGPROTO_* (0..10)`, `OnNewConnection` + `$network` override, `InstallerPathExclusions` & Tor handling |
| `3.3` | BoringSSL TLS Engine, Post-Quantum KeyShares, ALPN & ECH Config Fetcher | `AdguardCore.dll` (`AGEchConfigFetcher.cpp`, `ProtocolFilters::SSLFilter`) | `[x] Verified` | `Spec Ready` | `X25519MLKEM768`, `AGEchConfigFetcher`, `AGTlsInfoEvent` |
| `3.4` | Processing Chain, HTTP/1.1, HTTP/2, HTTP/3 (`ngtcp2`), WebSockets, Compression & HAR | `AdguardCore.dll` (`AGProcessingChain`, `AGHttp12*`, `AGHttp3*`, `websocket.cpp`, `har.cpp`) | `[x] Verified` | `Spec Ready` | `AGPUS`/`AGPRC` bidirectional chain, `http_session` (`1/2/3`), `ngtcp2`+`nghttp3` & `RBR_HTTP3_DISABLED=8` downgrade, `0xa00000` (10 MiB) buffer cap, `zlib`/`br`/`zstd` codecs, RFC 6455 WS & 8-state HAR 1.2 writer |
| `3.5` | Outbound Proxy (`oproxy`), IP Reachability & Anti-DPI Engine | `AdguardCore.dll` (`AGAntiDpiProcessingUnit.cpp`, `oproxy.cpp`, `AGIpReachabilityTester.cpp`) | `[x] Verified` | `Spec Ready` | TLS record/TCP split (`AGSP_* 0..5`), `Cookie: ___Shortbread=` (`15×357B`), `Host:` space juggling, 15-state `oproxy` (HTTP/S, SOCKS4/5+UDP, `adguard-h2oproxy`), 1 s coalesced reachability tester & dual-stack `AGFakeDns` |

## Track 4 — Content Filtering, Cosmetics, Scriptlets & Privacy (`AdguardCore.dll`)
Spec file: [specs/04-filtering-engine-cosmetics-scripts.md](file:///D:/Workspace/AdGuard-OSS-RE/specs/04-filtering-engine-cosmetics-scripts.md)

| ID | Micro-Phase | Target Binary / Artifact | Status | Depth | Key Observed Anchors |
|---|---|---|---|---|---|
| `4.1` | Filter Compiler (`AGFP*`) & URL/Network Matcher (`AGCApiPF*` / `UrlFilter`) | `AdguardCore.dll` | `[x] Verified` | `Spec Ready` | `AGFPDownloadAndCompile`/`AGFPPushDataChunk` (`50 MiB`), `0x08680020` trusted-only mask, `28` `RuleFlag`s, `17` `RESULT_RULE_TYPE` slots, `djb2_xor_hash` + 5-char shortcut quad-probe, 2-tier `$badfilter`, `0xa8`B redirect resource table |
| `4.2` | Header, URL Param, CSP, Permissions, Referrer & Cookie Modifiers | `AdguardCore.dll` (`AGFilterHeaders`, `urltransform.cpp`, `AGFilterContent`) | `[x] Verified` | `Spec Ready` | `MMR_* (0..0x100)`, `process_csp`, `apply_permissions_rules`, `41`-header `$removeheader` denylist, `$removeparam`/`$removeheader` `$important` short-circuit, `$cookie` (`0x50`B, `maxAge`/`sameSite=strict\|lax`, `100ns` FILETIME), `$urltransform` |
| `4.3` | Streaming HTML Parser (`$$` Rules) & Cosmetic CSS / ExtendedCSS Injection | `AdguardCore.dll` (`html_parser.cpp`, `AGFilterHtml`) | `[x] Verified` | `Spec Ready` | `$$`/`$@$`, `htmlrule_s (0x80B)`, 3 pseudo-classes (`:contains`/`:has-text`/`:abp-contains`), `10`-tag collapse set, `content-script v3.3.2` + `@adguard/extended-css v2.0.52`, `MCR_HTML_ELEM_REMOVED`/`MCR_COSMETIC_RULE`, malformed HTML recovery |
| `4.4` | Content Editors (`$replace`, `$jsonprune`, `$xmlprune`, `$hls`, ServiceWorker) & Scriptlets | `AdguardCore.dll` (`jsonprune.cpp`, `scriptlets.cpp`, `AGContentEditor`) | `[x] Verified` | `Spec Ready` | `$replace` (`{i,s}` + UTF8 `0x80000`), `4` HLS magics, `$jsonprune` (`0x30`B), `$xmlprune` (`0x38`B `pugixml` `0x137f` BOM-strip), SW v3.3.2 (`60000 ms`), `101` scriptlets (`corelibs v1.23.5`), `44` redirect resources |
| `4.5` | Stealth Mode Engine & Parental Control + SafeBrowsing V2 | `AdguardCore.dll` (`AGFilterStealthmode`, `AGFilterParentalControl`, `AGFilterSafebrowsing`) | `[x] Verified` | `Spec Ready` | `AppliedStealthmodeOption` (`15` flags), `10` `Sec-Ch-Ua*` headers, `12` `st-*` params, default IP `208.54.104.184`, `11` SafeSearch patterns (`9` engines), `5` exe exts (`.src` typo), fail-open SafeBrowsing `/dns-query` |
| `4.6` | Userscripts Engine (`uscr_*`, `GM_*` SQLite) & In-Proxy Local API (`AGLocalApiServer`) | `AdguardCore.dll` (`AGUserscript.cpp`, `AGBrowserApi.cpp`, `AGLocalApiServer.cpp`) | `[x] Verified` | `Spec Ready` | `gm_values` DDL + `7` SQL queries, `15` routes (`6` public), `12` grant mappings, `GXS_*` 5-state XHR (`10+2` req / `6` CORS resp), `userscript-transformer v2.2.3`, `28` `@` directives, HMAC-SHA256 `ust` + `ltt` auth |

## Track 5 — DNS Proxy, Transports & Leak Firewall (`AdguardDns.dll`)
Spec file: [specs/05-dns-proxy-and-leak-protection.md](file:///D:/Workspace/AdGuard-OSS-RE/specs/05-dns-proxy-and-leak-protection.md)

| ID | Micro-Phase | Target Binary / Artifact | Status | Depth | Key Observed Anchors |
|---|---|---|---|---|---|
| `5.1` | DNS Listeners (UDP/TCP/`Tcp4ForEch`), CoreLibs DNS Interception & FakeDNS | `AdguardDns.dll`, `AdguardCore.dll`, `Adguard.DnsApi.dll` | `[x] Verified` | `Spec Ready` | `AdguardDns v2.10.1` (`66` exports), `14` `AGDPIR_*` codes, libuv UDP (`200B`)/TCP (`272B`, backlog `128`), atomic `AGDPRO_FILTERS` swap, `AGFakeDns` `127.0.0.1`+best-effort `::1`, DoH `ECHConfigList` cache |
| `5.2` | Upstream Protocols (Plain, DoH, DoT, DoQ, DNSCrypt, `sdns://`), Bootstrapping & Fallback | `AdguardDns.dll` | `[x] Verified` | `Spec Ready` | `5` transports (`Plain`/`DoH`/`DoT`/`DoQ`/`DNSCrypt`), `6` URL schemes + `sdns://`, `X_SALSA_20`/`X_CHACHA_20_POLY_1305`, `Direct`/`Http`/`SocksOProxy` bootstrapper, fallback pattern validator, synthetic negative SOA |
| `5.3` | ResponseCache, Optimistic Cache, DNS64, SVCB/HTTPS ECH & H3 ALPN Stripping | `AdguardDns.dll` | `[x] Verified` | `Spec Ready` | `ResponseCache` key `"{}\|{}\|{}{}\|<qname>"`, optimistic `ttl=1` + LRU bump + bg refresh/remove, `5` DNSSEC scrubbed RRs (`43,48,47,50,46`), DNS64 RFC 7050 (`192.0.0.170/171`) + RFC 6052 byte-8 skip, `SvcbParams` TLV strip `ECH(5)` & `"h3"` in `ALPN(1)` |
| `5.4` | DNS Adblock/Hosts Matching, Blocking Modes & WFP DNS Leak Firewall | `AdguardDns.dll` | `[x] Verified` | `Spec Ready` | Blocking modes (`0..3`), `$dnsrewrite` + CNAME re-query, `AGRGO_IMPORTANT`/`DNSTYPE`, `WfpFirewall` dynamic session (`w=15/2/1` across 4 ALE layers), `Tcpip[6]\...\NameServer` + min-metric adapter GUID |

## Track 6 — FilterListManager, Databases & App State (`AdGuardFLM.dll` + `default.adg`)
Spec file: [specs/06-flm-storage-and-settings.md](file:///D:/Workspace/AdGuard-OSS-RE/specs/06-flm-storage-and-settings.md)

| ID | Micro-Phase | Target Binary / Artifact | Status | Depth | Key Observed Anchors |
|---|---|---|---|---|---|
| `6.1` | FLM SQLite Schema, Diff Updates (`rcs_diff`) & Filter Integrity Signatures | `AdGuardFLM.dll`, `agflm_standard.db`, `agflm_dns.db` | `[x] Verified` | `Spec Ready` | Verbatim 12-table DDL (`schema_version=7`) + migrations `001..007`, `BLAKE3` `text_hash` live-verified, `derive_key("adguard-flm integrity signature v1")` + `filter_count:` LE `keyed_hash`, same-origin/`file://` `!#include` guard |
| `6.2` | FLM Protobuf-over-FFI (`flm_call_protobuf`), Compilation & `!#if`/`!#include` Directives | `AdGuardFLM.dll`, `AdGuard.FilterListManager.dll` | `[x] Verified` | `Spec Ready` | `7` C ABI exports, `FLMConstants` (`0x80000000`/`0`/`-2000000000`), `RustResponse` (`0x20B`), `36` `FfiMethod` cmds, full Protobuf field numbers, `AGOuterError (0..20)`, `!#if` boolean grammar, `adguard-flm/2.6.2` |
| `6.3` | Settings Persistence, Known Apps Discovery, Tracker/Company DB & Statistics Engine | `default.adg/settings.json`, `adguard.db`, `statistics.db`, `Adguard.Service.dll` | `[x] Verified` | `Spec Ready` | `SchemeVersion=1370`, all `28` `WindowsAdvancedSettings`, `150` KnownApps (`Tor`/`Tor Browser` HTTPS-off), `4,289` `HttpsExclusions`, `2,368` Companies / `3,330` Trackers (`{6,101,15}`), `120 s` `CollectedStatisticsRuntimeBuffer`, encrypted `statistics.db`/`adguard.db` |

## Track 7 — Desktop UI, WPF Diagnostics & Browser Companion
Spec file: [specs/07-ui-routes-and-extension-host.md](file:///D:/Workspace/AdGuard-OSS-RE/specs/07-ui-routes-and-extension-host.md)

| ID | Micro-Phase | Target Binary / Artifact | Status | Depth | Key Observed Anchors |
|---|---|---|---|---|---|
| `7.1` | Sciter Frontend Architecture, `73` Routes, `8` Wizard Steps & Bridge Services | `Adguard.UI.dll`, `Adguard.UI.Models.dll`, `AdGuard.Sciter.Adblocker.dll` | `[x] Verified` | `Spec Ready` | `SAr\0` archive (`668` entries), Sciter `6.0.3.18` / schema `1.139.0` / `38` locales, all `73` `RouteName` + `8` `WizardRouteName`, all `52` in-scope `AdGuard.Sciter.I*Service` (`179` methods), `Protobuf`/`Json` serializers |
| `7.2` | WPF Filtering Log, Rule Generator & AvalonEdit Rule/Filter Editors | `Adguard.exe`, `Adguard.Service.dll`, `AdguardCore.dll` | `[x] Verified` | `Spec Ready` | `101`-prop `LogRecordUI`, `LogRecordType (0..5)`, `BlockType (0..17)`, `ContentTypeUI (0..2047)`, `DMF=14`, `10k` cap, `3 MiB`/`1024`-char wrap, `2000`/`10 ms` batch loader, HTTP/DNS rule facades |
| `7.3` | Browser Companion (`Adguard.BrowserExtensionHost.exe`) & Tray / Toast UX | `Adguard.BrowserExtensionHost.exe`, `Adguard.exe` | `[x] Verified` | `Spec Ready` | `5` live manifests, `3` HKLM keys, IL-verified 4B LE stdio framing, `CommandType (0..13)`, `17`-method `IHostApplicationApi`, `PauseFiltering` ephemeral rule + `30 s` delay, `TaskbarMenu` (`6` icons), `31` `TrayPopupManager` popups, Toast GUID `bd259e03-...` |

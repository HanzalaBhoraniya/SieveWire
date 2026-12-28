# SieveWire — Master Clean-Room Build Brief (Google AI Studio + Rust / Tauri v2 / Wintun)

> **Purpose:** Single source of truth for building a **100% free, open-source, zero-telemetry, ultra-low-RAM system-wide adblocker, privacy guard, encrypted DNS proxy, and Anti-DPI tool for Windows** — powered by our **30/30 verified clean-room specifications** in [`specs/`](./specs).
>
> **Important Branding & Clean-Room Rule:** Do **NOT** use the "AdGuard" name, logos, trademarks, proprietary `*.adtidy.org` endpoints, licensing checks, DRM, trial timers, telemetry uploads, or hardcoded database passphrases. Brand the product as **SieveWire** (`github.com/HanzalaBhoraniya/SieveWire`) and use public open-source filter lists.

---

## 1. Target Tech Stack (`$0` Cost, Maximum Performance, Lowest RAM)

| Layer | Technology | Target Footprint | Why |
|---|---|---:|---|
| **Core Engine & Service** | **Rust** (`tokio` async runtime) | **~15–35 MB idle RAM** | Zero GC, memory-safe parsing of untrusted TLS/HTTP/HTML/DNS bytes, C++-level throughput |
| **System-Wide Interception (`$0`)** | **`Wintun`** (official Microsoft-signed WireGuard TUN driver, dynamically loaded `wintun.dll` at runtime) | `< 5 MB` | Captures all TCP/UDP/DNS across every Windows app with **$0 EV driver signing cost** and no Test Mode |
| **DNS Leak Firewall (`$0`)** | **User-Mode WFP API (`fwpuclnt.dll`)** with `FWPM_SESSION_FLAG_DYNAMIC` | `< 1 MB` | Blocks port `53` leaks system-wide without any custom `.sys` driver (see `specs/05` §5.4) |
| **Fallback Zero-Driver Mode** | **Windows System Proxy + Local Encrypted DNS + Companion Extension** | `< 1 MB` | Lets users opt out of the virtual TUN adapter (e.g., strict anti-cheat games) |
| **TLS / HTTPS MITM** | **`rustls` + `aws-lc-rs`** (supports PQ `X25519MLKEM768` & ECH) + **`rcgen`** (per-install ECDSA P-256 Root CA & leaf certs) | Low | Matches modern Chrome/Firefox fingerprints; never uses a static shared leaf key |
| **HTTP/1.1, HTTP/2, HTTP/3, WS** | **`hyper`**, **`h2`**, **`quinn`** (optional H3/H2 downgrade), **`tokio-tungstenite`** | Low | Full modern web stack with `10 MiB` body-filter threshold |
| **Compression** | **`flate2`** (`gzip`/`deflate` + raw `-15` fallback), **`brotli`**, **`zstd`** | Low | Dual `8 KiB` streaming buffers; re-encode `gzip`/`deflate` by `Accept-Encoding` `q`-weight |
| **Filtering Engine** | **`adblock`** (Brave's Rust crate) + **`lol_html`** (zero-copy streaming HTML) + **`serde_json`** (`$jsonprune`) + **`quick-xml`** (`$xmlprune`) + **`regex`** (`$replace`) | Low | Safe, fast, supports EasyList + AdGuard syntax, ExtendedCSS, Scriptlets |
| **DNS Proxy** | **`hickory-dns`** / custom async `tokio` + `rustls` + `quinn` (Plain, DoH, DoT, DoQ `"doq"`, DNSCrypt, `sdns://`) | Low | Optimistic cache (`ttl=1` + bg refresh), DNS64 RFC 7050/6052, SVCB/HTTPS ECH & H3 strip |
| **Storage & Integrity** | **SQLite (`rusqlite`) + `blake3`** | `< 5 MB` | 12-table FLM schema, differential updates, BLAKE3 keyed integrity signatures (`specs/06` §6.1) |
| **WireGuard Tunnel (`$0`, optional)** | **`boringtun`** (Cloudflare's open-source Rust WireGuard crate) sharing the **same `Wintun` adapter** | `< 3 MB` | BYO `.conf` encrypted tunnel (self-hosted VPS, home router, or privacy VPN) — zero second TUN driver, zero double-TUN conflicts! |
| **IPC (UI ↔ Service)** | **gRPC (`tonic`) or typed JSON-RPC over Windows Named Pipes** (DACL-restricted) | `< 1 MB` | Replaces legacy WCF + `NetDataContractSerializer` (`specs/02` §2.2) |
| **Desktop Shell** | **Tauri v2** (built-in Windows **WebView2**) | **0 MB** UI RAM when minimized to tray | Destroy WebView2 window on minimize-to-tray so only the Rust service stays running |
| **Frontend UI** | **React + TypeScript + Tailwind CSS** + **`@tanstack/react-virtual`** + **Monaco / CodeMirror** | Loaded only while open | All `73` routes, `8`-step onboarding wizard, `38` locales (incl. RTL), virtualized Filtering Log |

> **Cloud Preview vs. Windows Local Build (CRITICAL for AI Studio):**
> Google AI Studio runs in the cloud and cannot execute Windows `wintun.dll`, `fwpuclnt.dll`, `CertOpenStore`, `GetExtendedTcpTable`, or compile Windows `.exe` files directly.
> **Design rule:** Hide every OS-specific hook behind clean **Rust traits** (`PacketCapture`, `DnsFirewall`, `CertStore`, `ProcessLookup`, `RegistryPolicy`, `TrayHost`) with:
> - A **mock/no-op adapter** so the full UI + API + mock Filtering Log run seamlessly in web/cloud preview.
> - Real **`#[cfg(windows)]` implementations** so `cargo tauri build` on Windows produces the real `.exe` installer!

---

## 2. Clean Repository / Monorepo Layout

```text
sievewire/
├── crates/
│   ├── sievewire-core/      # Shared DTOs, enums, rule types, config schema (mirrors specs/02, 06, 07)
│   ├── sievewire-filter/    # adblock engine, $removeparam/$removeheader/$csp/$cookie/$replace/$jsonprune/$xmlprune/$hls, HTML/CSS/Scriptlets (specs/04)
│   ├── sievewire-mitm/      # Root CA (rcgen), rustls PQ/ECH, HTTP/1.1+2+3, WS, compression, HAR 1.2, Anti-DPI, outbound proxy, FakeDNS (specs/03)
│   ├── sievewire-dns/       # Plain/DoH/DoT/DoQ/DNSCrypt/sdns://, ResponseCache + optimistic, DNS64, SVCB ECH/H3 strip, blocking modes, WFP leak firewall (specs/05)
│   ├── sievewire-tunnel/    # Optional WireGuard tunnel client (boringtun) sharing Wintun; BYO .conf import, split-tunnel by app/CIDR, kill-switch toggle
│   ├── sievewire-flm/       # 12-table SQLite FLM, diff updates, !#if/!#include preprocessor, BLAKE3 integrity signing (specs/06 §6.1-6.2)
│   ├── sievewire-os-win/    # #[cfg(windows)] Wintun capture, fwpuclnt.dll WFP, CertOpenStore + Firefox NSS, GetExtendedTcpTable, Registry snapshot/restore (specs/01, 02.3, 02.4)
│   ├── sievewire-ipc/       # Named Pipe JSON-RPC/gRPC server+client, bounded DropOldest event stream (specs/02 §2.2)
│   ├── sievewire-svc/       # Headless Windows Service binary: sievewire-svc.exe (~15-35 MB RAM)
│   └── sievewire-host/      # Native Messaging host binary: sievewire-host.exe (4-byte LE stdio JSON, specs/07 §7.3)
├── src-tauri/               # Tauri v2 desktop shell: sievewire-ui.exe + System Tray + NSIS/WiX installer bundler
├── src/                     # React + TypeScript + Tailwind UI (73 routes, 8-step wizard, Filtering Log, Rule Generator, Filter Editor)
├── extension/               # Optional MV3 Browser Companion (Chrome/Edge/Firefox) speaking 4-byte LE stdio via sievewire-host.exe
├── specs/                   # Verified 30/30 clean-room reverse-engineering specifications (read-only reference)
├── OSS_BUILD_BRIEF.md       # This file
├── TRACKER.md               # Verified 30/30 RE progress tracker
└── README.md
```

**Planned Installer Outputs (one NSIS/WiX `SieveWire-Setup.exe`):**
1. `sievewire-svc.exe` — background Rust Windows Service
2. `sievewire-ui.exe` — Tauri v2 desktop UI (destroys WebView2 when hidden to tray)
3. `sievewire-host.exe` — Chrome/Edge/Firefox Native Messaging host
4. `sievewire-ctl.exe` *(optional)* — privileged CLI helper (`--service-run`, `--service-stop`, `--cleanup-certs`, `--uninstall`)

*(End user drops official signed `wintun.dll` (`x64`/`arm64`) alongside `sievewire-svc.exe` during local Windows packaging.)*

---

## 3. Feature Specification Map (1:1 to `specs/01`–`07.md`)

| Domain | Reference Spec | Must-Have Capabilities |
|---|---|---|
| **Interception & Exclusions** | [specs/01](specs/01-drivers-and-interception.md) | `Wintun` TUN capture + zero-driver System Proxy fallback; self-PID bypass; loopback double-MITM guard; `ExcludedIpRanges`; per-app & UWP AppContainer filtering; existing socket cutover |
| **Service Lifecycle & IPC** | [specs/02 §2.1–2.2](specs/02-service-ipc-and-os-hooks.md) | Startup order: `Logger → CertStore → DNS → Proxy Listener → Capture/Rules`; hot-reload without dropping sockets; fault rollback; typed RPCs + streaming push events; `57`-field backend `LogRecord` |
| **Windows Privacy Blocker** | [specs/02 §2.3](specs/02-service-ipc-and-os-hooks.md) | First-write snapshot & restore for all `8` HKLM policy/service keys: Windows Telemetry (`AllowTelemetry` x2 + `DiagTrack`), Advertising ID, Defender `SubmitSamplesConsent`, WAP Push (`dmwappushservice`/`svc`), AutoLogger `.etl` wipe, and Windows Recall (`AllowRecallEnablement`) |
| **CLI, URI Schemes & Updater** | [specs/02 §2.4](specs/02-service-ipc-and-os-hooks.md) | Custom URI schemes (`sievewire:`, `sdns://`); single-instance forwarding; Store app normalization (using `PackageFamilyName`, not bare exe basename); GitHub Releases updater (`UpdateState 0..7`) with SHA-256 verification |
| **TLS/HTTPS MITM & Certs** | [specs/03 §3.1–3.3](specs/03-tls-mitm-http-and-antidpi.md) | Per-install ECDSA P-256 Root CA (`Windows Root` + Firefox `ImportEnterpriseRoots`/NSS `certutil`); PQ `X25519MLKEM768` mirroring; ECH lookup (`TYPE 65`) & retry caching; EV bypass (`17` OIDs + `evhosts` SQLite); CT + CRLite (upstream Mozilla Remote Settings) + OCSP fallback |
| **HTTP/1.1, H2, H3, WS & HAR** | [specs/03 §3.4](specs/03-tls-mitm-http-and-antidpi.md) | Bidirectional processing pipeline; H3 downgrade toggle; `10 MiB` (`0xa00000`) streaming body guard; `zlib`/`deflate` (raw `-15` fallback)/`br`/`zstd`; RFC 6455 WS; 8-state HAR 1.2 writer |
| **Anti-DPI, Outbound Proxy & FakeDNS** | [specs/03 §3.5](specs/03-tls-mitm-http-and-antidpi.md) | TLS ClientHello SNI split (`AGSP 0..5` + delay timer); HTTP space juggling; Cookie first-packet padding (`15×357 B` configurable); Direct / HTTP(S) `CONNECT` / SOCKS4 / SOCKS5(+UDP) / H2 proxy; `1 s` coalesced reachability probe; dual-stack FakeDNS |
| **WireGuard Tunnel (New OSS Extra)** | *`crates/sievewire-tunnel/`* | Optional **`boringtun`** WireGuard client riding the **same `Wintun` adapter** (`App → Wintun → AdBlock/DNS → [Anti-DPI OR WireGuard Tunnel] → Internet`); `.conf` import/export, peer handshake status & RX/TX counters, per-app/CIDR split-tunneling, and DNS-through-tunnel routing (no proprietary free exit servers operated) |
| **Content Filtering Engine** | [specs/04 §4.1–4.4](specs/04-filtering-engine-cosmetics-scripts.md) | URL/network matcher (`28` rule flags, `$badfilter`, `$important`, `$redirect` resources); `$removeparam`, `$removeheader` (`41`-header denylist), `$csp`, `$permissions`, `$referrerpolicy`, `$cookie`, `$urltransform`; streaming HTML (`$$`/`$@$`); Cosmetic CSS + ExtendedCSS; `$replace`, `$jsonprune`, `$xmlprune`, `$hls`; Scriptlets |
| **Stealth, Parental & SafeBrowsing** | [specs/04 §4.5](specs/04-filtering-engine-cosmetics-scripts.md) | All `15` `AppliedStealthmodeOption` flags; `hideIp` (blank default, no hardcoded public IP); `hideUserAgent` + sync all `10` `Sec-Ch-Ua*` headers; `DNT`/`Sec-GPC` (with `Trident/` quirk); `X-Client-Data`; `Referer`; 1p/3p cookie TTL; 3p cache/Auth strip; WebRTC/Push/Location/Flash/Java script params; SafeSearch (`9` engines / `11` verified patterns); exe block (`.exe/.msi/.bat/.cmd/.scr`); salted password hash (`argon2id`); fail-open phishing/malware check |
| **Userscripts & Local API** | [specs/04 §4.6](specs/04-filtering-engine-cosmetics-scripts.md) | `gm_values` SQLite DDL (`id, name, key, val`), `28` `@` directives, `12` `@grant` APIs, `GM_xmlhttpRequest` (`@connect`, `60 s` timeout, forbidden req/CORS resp headers), HMAC-SHA256 `ust` + `unique_name` auth |
| **Encrypted DNS & Leak Firewall** | [specs/05](specs/05-dns-proxy-and-leak-protection.md) | Plain, DoH, DoT, DoQ (`"doq"`), DNSCrypt, `sdns://` (`0..4`), bootstrap + fallback patterns, parallel racing; `ResponseCache` + optimistic (`ttl=1` + bg refresh); DNS64 (RFC 7050/6052); SVCB/HTTPS `ECH(5)` & `h3` `ALPN(1)` strip; blocking modes (`0..3`); `$dnsrewrite` + CNAME re-query; user-mode `fwpuclnt.dll` dynamic WFP leak firewall (`weight 15 > 2 > 1`) |
| **FLM, Settings & Statistics** | [specs/06](specs/06-flm-storage-and-settings.md) | Verbatim 12-table SQLite DDL (`schema_version=7`), diff updates, `!#if`/`!#include` preprocessor, `BLAKE3` `text_hash` & keyed signatures; settings import/export/reset; `28` advanced settings; `120 s` buffered stats collector (`1d/7d/14d/All`) by App / Exe / Company / Domain / Subdomain / DNS |
| **UI Routes & Bridge API** | [specs/07 §7.1](specs/07-ui-routes-and-extension-host.md) | All `73` logical routes (omit License/Promo views), `8`-step onboarding wizard, `52` in-scope domain service contracts (`Get*`, `Set*`, `On*Updated`) using unified `{ errorCode, errorDescription }` envelope, `38` locales incl. RTL |
| **Filtering Log, Rule Gen & Editors** | [specs/07 §7.2](specs/07-ui-routes-and-extension-host.md) | `10,000`-record ring buffer, opt-in debug flag lifecycle (`14`), `101`-field `LogRecordUI`, `4` detail tabs (`General`/`Network`/`Preview`/`Html`), `500 ms` search debounce, `1,000`-item autocomplete, `3 MiB` / `1,024`-char line-wrap preview, HTTP+DNS Rule Generator (`Block=0/Unblock=1`, flags `1/2/4/8/16/32`), batched editor (`2000`/`10 ms`, `status:enabled`/`disabled`, undo limit `Int32.MaxValue`) |
| **Browser Companion, Tray & Toasts** | [specs/07 §7.3](specs/07-ui-routes-and-extension-host.md) | Native Messaging host (`4`-byte LE length + UTF-8 JSON stdio), `CommandType (0..13)` + `StartApp`, ephemeral `pauseFiltering` (`30 s` default) vs persistent `setFilteringStatus`, `5 s` reconnect loop, `6`-state tray icon (`_n` dark/light), `28` in-scope toast categories, `5 min` fallback popup auto-close |

---

## 4. Public Open-Source Filter Lists (Default Bootstrap)

Use public, freely licensed filter lists instead of proprietary bundled DBs:
- **Ad Blocking:** EasyList, AdGuard Base Filter (public GitHub mirror)
- **Privacy / Tracking:** EasyPrivacy, AdGuard Tracking Protection
- **Annoyances:** Fanboy's Annoyance List / Cookie Notices
- **DNS Blocklist:** OISD Basic/Big, Hagezi Multi Light/Normal, StevenBlack Hosts

---

## 5. Strict Exclusions (DO NOT IMPLEMENT)

- Software licensing, activation keys, trial timers, or paywall UI routes (`SettingsLicense`, `ILicenseService`)
- Account login / OAuth / affiliate tracking (`IAuthenticationService`)
- Telemetry, analytics, crash-report, or feedback upload endpoints (`ITelemetryService`, `sendAnonymousStatistics`)
- Hardcoded database encryption passphrases
- Proprietary AdGuard trademarks, icons, logos, or `*.adtidy.org` backend API mirrors
- Any custom unsigned `.sys` kernel driver (we use signed `Wintun` + user-mode `fwpuclnt.dll` instead)

---

## 6. Recommended Build Order (Push Directly to This Repo)

1. **Scaffold Monorepo & Shared Contracts** (`sievewire-core`, `sievewire-ipc`, Tauri v2 + React/TS/Tailwind shell, mock backend adapter so UI runs immediately in preview).
2. **Complete Desktop UI** (`73` routes minus License/Promo, `8`-step onboarding wizard, dark/light theme, `38`-locale i18n framework with RTL, virtualized Filtering Log with 4 detail tabs, Rule Generator modal, Monaco/CodeMirror Filter & Userscript Editors, Statistics charts, WireGuard Tunnel `.conf` screen).
3. **Core Rust Engines** (`sievewire-flm` SQLite+BLAKE3, `sievewire-dns` encrypted proxy+cache+blocking modes, `sievewire-tunnel` `boringtun` WireGuard client, `sievewire-filter` rules+modifiers+HTML/cosmetics/JSON/XML/scriptlets, `sievewire-mitm` CA+TLS PQ/ECH+HTTP/1.1+2+3+Anti-DPI+oproxy).
4. **Windows Adapters & Packaging** (`sievewire-os-win` `Wintun` + `fwpuclnt.dll` WFP leak firewall + `CertOpenStore`/NSS + `GetExtendedTcpTable` + registry snapshot/restore, `sievewire-svc.exe`, `sievewire-host.exe`, MV3 browser companion, Tauri NSIS/WiX installer).
5. **QA & Test Vectors** — verify against all **`228` concrete test vectors** in `specs/01`–`07.md`!

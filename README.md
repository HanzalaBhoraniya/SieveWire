# SieveWire — Clean-Room Open-Source AdBlocker, Privacy Suite & Tunnel

Complete, verified **clean-room architectural blueprint (`30 / 30` phases, `6,509` lines, `533 KB`, `228` test vectors)** for building a **$0, zero-telemetry, ultra-low-RAM system-wide adblocker, encrypted DNS proxy, Anti-DPI tool, optional WireGuard tunnel (`boringtun`), and Windows privacy suite** using **Rust + Tauri v2 + React/TypeScript + Wintun + User-Mode WFP**.

> **Legal / Clean-Room Notice:** This repository contains **zero** copyrighted binaries, DLLs, `.sys` drivers, bundled proprietary databases, licensing/DRM details, telemetry protocols, or hardcoded secrets.

---

## Start Here (For Google AI Studio & Coding Agents)

1. **[`OSS_BUILD_BRIEF.md`](./OSS_BUILD_BRIEF.md)** — Master build spec (tech stack, Rust crates, `$0` Wintun + User-Mode WFP + optional `boringtun` WireGuard tunnel architecture, monorepo layout, exclusions, default public filter lists, and build order).
2. **[`TRACKER.md`](./TRACKER.md)** — `30 / 30` verified micro-phase index across `7` tracks.
3. **[`00-product-inventory.md`](./00-product-inventory.md)** — High-level component topology.
4. **[`AGENT_GUIDE.md`](./AGENT_GUIDE.md)** — Documentation standard & contributor guide.

## Complete Clean-Room Specifications (`specs/`)

| Track | Spec File | Scope |
|---|---|---|
| **1** | [`specs/01-drivers-and-interception.md`](./specs/01-drivers-and-interception.md) | Packet/stream interception, `Redirect` vs `OnTheFly`, rule matching, socket cutover, AV coexistence *(clean-room target replaces `.sys` with signed `Wintun`)* |
| **2** | [`specs/02-service-ipc-and-os-hooks.md`](./specs/02-service-ipc-and-os-hooks.md) | Service lifecycle, DI, `168` in-scope IPC RPCs + `60` push events, Windows Telemetry/Recall registry blocker (`8` HKLM keys + snapshots), CLI, URI schemes, updater |
| **3** | [`specs/03-tls-mitm-http-and-antidpi.md`](./specs/03-tls-mitm-http-and-antidpi.md) | Root CA, EV/CT/OCSP/CRLite, proxy dispatch, BoringSSL/Rustls PQ & ECH, HTTP/1.1+2+3, WS, compression, HAR 1.2, outbound proxy, FakeDNS & Anti-DPI |
| **4** | [`specs/04-filtering-engine-cosmetics-scripts.md`](./specs/04-filtering-engine-cosmetics-scripts.md) | Filter compiler, URL matcher, header/cookie/CSP/param modifiers, streaming HTML (`$$`), cosmetics/ExtendedCSS, `$replace`/`$jsonprune`/`$xmlprune`/`$hls`, scriptlets, Stealth Mode, SafeSearch (`9` engines), SafeBrowsing, Userscripts & `GM_*` SQLite |
| **5** | [`specs/05-dns-proxy-and-leak-protection.md`](./specs/05-dns-proxy-and-leak-protection.md) | DNS listeners, Plain/DoH/DoT/DoQ/DNSCrypt/`sdns://`, `ResponseCache` + optimistic cache, DNS64, SVCB/HTTPS ECH/H3 stripping, blocking modes, `$dnsrewrite` & user-mode WFP DNS leak firewall |
| **6** | [`specs/06-flm-storage-and-settings.md`](./specs/06-flm-storage-and-settings.md) | 12-table SQLite FLM DDL, diff updates, `!#if`/`!#include`, BLAKE3 integrity signing, FFI schemas, settings, known apps, tracker/company DB & statistics engine |
| **7** | [`specs/07-ui-routes-and-extension-host.md`](./specs/07-ui-routes-and-extension-host.md) | `73` routes, `8`-step wizard, `52` in-scope bridge services, `38` locales, Filtering Log (`101`-prop DTO, `10k` cap, 4 tabs), Rule Generator, Filter Editor, Browser Companion (`4`-byte LE stdio) & Tray/Toast UX |

## Quality Gate

Every single micro-phase (`1.1`–`7.3`) includes all `8` required sections (`Observed Anchors`, `Byte-Level Structs/Enums/Contracts`, `Mermaid Diagram + Pseudocode`, `Edge Cases`, `Clean-Room Design`, `Test Vectors`, `UI / AI Studio Contract`, `Open Questions / UNVERIFIED Tags`).
Run `_artifacts/audit_specs.ps1 -FilePattern '^0[1-7]-'` to verify zero missing sections, zero unmapped symbols, and zero tracker mismatches.

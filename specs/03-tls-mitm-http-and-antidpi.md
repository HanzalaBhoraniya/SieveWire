# Track 3 — TLS/HTTPS MITM, Protocol Parsing & Anti-DPI (`AdguardCore.dll`)

> **Binaries (Portable Paths & SHA-256):**
> - `C:\Program Files\AdGuard\x64\AdguardCore.dll` (`10,246,280` B) — `sha256: 46326c682c582db162b452774fc226dabdc0218161a7270b40192a00096fa3ac`
> - `C:\Program Files\AdGuard\x64\AdguardCoreTools.dll` (`1,471,624` B) — `sha256: c67c907f5420c21c74ef96ebedfbe632940218f668039928a40f04eb4040060c`
> - `C:\Program Files\AdGuard\Adguard.Core.dll` (`179,336` B) — `sha256: 960158ce18dee30fa6eda4621f3b607e7e8644d55da1493531e6305ad94ccd3f`
> - **Managed Orchestration:** `Adguard.Service.dll` (`CertificateService`, `CrliteService`, `ProxyServerCallbackHandler`, `InstallerPathExclusions`)
> - **Out of Scope:** Software licensing, activation keys, trial checks, DRM, telemetry upload protocols.

---

## Micro-Phase `3.1` — Root CA Generation, PEM/Store Installer & EV/CT/OCSP/CRLite Validation
- **Status:** `[x] Verified` | **Depth:** `Spec Ready`
- **Targets:** `AdguardCore.dll` (`sha256: 46326c682c582db1...`), `AdguardCoreTools.dll` (`sha256: c67c907f5420c21c...`), `Adguard.Core.dll` (`sha256: 960158ce18dee30f...`)

### 1. Observed Anchors & Symbol Map

| Ghidra Symbol | Semantic Name | Binary | Signature / Purpose | Verification Source |
|---|---|---|---|---|
| `AGProxyUtils_generateCACertKeyPair` (`0x1800b4160`) → `FUN_1801fc7c0` / `FUN_1801fc0b0` / `FUN_1801fada0` | `GenerateCaCertKeyPair` / `BuildX509Cert` | `AdguardCore.dll` | Generates 2048-bit RSA SHA-256 CA (`days=0x1c84`, `isCa=1`, `genKey=1`) | Ghidra decompile |
| `FUN_180085180` | `DefaultCaSubjectNameInit` | `AdguardCore.dll` | Sets default CN `"Adguard Personal CA"` | Ghidra decompile |
| `AGProxyUtils_validateCACertAndKey` (`0x1800b4860`) | `ValidateCaCertAndKey` | `AdguardCore.dll` | Returns `0..4` (valid / bad cert / bad key / expired / mismatch) | Ghidra decompile |
| `FUN_180023a20` | `WinOpenSystemCertStore` | `AdguardCoreTools.dll` | Opens `CERT_SYSTEM_STORE_LOCAL_MACHINE \| OPEN_EXISTING (0x24000)` | Ghidra decompile |
| `FUN_1800233f0` / `FUN_180023620` / `FUN_1800237b0` | `WindowsCertInstall` / `IsInstalled` / `Remove` | `AdguardCoreTools.dll` | CryptoAPI install/query/delete (`CERT_STORE_ADD_REPLACE_EXISTING=3`) | Ghidra decompile |
| `FUN_180022b40` / `FUN_180020160` | `ScanNssProfiles` / `WriteTempDerCert` | `AdguardCoreTools.dll` | Scans Firefox/Pale Moon/Cyberfox `cert9.db`/`cert8.db`, writes temp DER | Ghidra decompile |
| `FUN_180020b40` / `FUN_180021280` / `FUN_180021b80` | `FirefoxCertInstall` / `IsInstalled` / `Remove` | `AdguardCoreTools.dll` | Invokes `certutil.exe -A -t TCu` / `-L` / `-D` | Ghidra decompile |
| `FUN_18022a010` / `FUN_18022d9e0` | `CertVerifierCtor` / `CertVerifierInit` | `AdguardCore.dll` | Initializes pins, 121 roots, 17 EV OIDs, CT log list | Ghidra decompile |
| `FUN_18023be50` / `FUN_18023bd60` / `FUN_18023bde0` / `FUN_18022da30` | `InitPins` / `InitMozillaRoots` / `InitEvOids` / `InitCtLogs` | `AdguardCore.dll` | Built-in static pins, `0x79` (`121`) Mozilla roots, `17` EV OIDs, CT list | Ghidra decompile |
| `FUN_18022ea90` | `VerifyServerCertChain` | `AdguardCore.dll` | Full chain, hostname, pinning, CT, CRLSet, CRLite, OCSP, EV pipeline | Ghidra decompile |
| `FUN_1802040a0` / `FUN_180204b90` | `FormatCertVerifyError` / `MapCertVerifyAction` | `AdguardCore.dll` | Switch `0..25` (`26` codes) → action `0` (allow) / `1` (revoked) / `2` (fail) | Ghidra decompile (verified) |
| `FUN_18022b860` / `FUN_180027b20` | `CheckCRLite` / `crlite_query` (Rust) | `AdguardCore.dll` | Local CRLite filter query by `(issuerSpkiSha256, serial, sctList)` | Ghidra decompile |
| `FUN_180233690` | `VerifyStapledOcsp` | `AdguardCore.dll` | Verifies stapled OCSP response when CRLite returns uncovered | Ghidra decompile |
| `FUN_180182620` / `FUN_18017da70` | `EvHostsDbInit` / `EvHostsDbInsert` | `AdguardCore.dll` | Manages SQLite `evhosts` bypass cache | Ghidra decompile |

### 2. Byte-Level Data Structures, Enums & Wire/IPC Contracts

#### A. Root CA X.509 v3 Profile
| Field | Value |
|---|---|
| Key / Signature | 2048-bit RSA (`0x800`), `EVP_sha256()` *(leaf certs share a static `0x4a8`B key unless custom gen requested)* |
| Subject / Issuer | `C="EN"`, `O="AdGuard"`, `CN=<name>` (default `"Adguard Personal CA"`) |
| Validity | `notBefore = now - 1 day`, `notAfter = now + 7299 days` (`20 years`, `0x1c84 - 1`) |
| Extensions | `NID_basic_constraints (87) = "critical,CA:TRUE"`, `NID_key_usage (83) = "critical,keyCertSign,cRLSign"` |

#### B. `ValidateCaCertAndKey` Return Codes
`0=Valid`, `1=InvalidCert (d2i_X509)`, `2=InvalidKey (d2i_PrivateKey)`, `3=Expired (notAfter < now)`, `4=KeyMismatch (EVP_PKEY_cmp != 1)`.

#### C. Complete Certificate Verification Enum (`0..25` = `26` Values — Verified Directly from `FormatCertVerifyError` & `MapCertVerifyAction`)
| Code | Hex | Exact String Literal | Action (`+0x30`) | Meaning |
|---:|---|---|---:|---|
| `0` | `0x00` | `"OK"` | `0` (Allow) | Chain valid |
| `1` | `0x01` | `"VERIFIER_NOT_INITIALIZED"` | `2` (Fail) | Verifier uninitialized |
| `2` | `0x02` | `"OUT_OF_MEMORY"` | `2` (Fail) | Allocation error |
| `3` | `0x03` | `"HOST_NAME_MISMATCH"` | `2` (Fail) | SAN/CN mismatch |
| `4` | `0x04` | `"NOT_YET_VALID"` | `2` (Fail) | `notBefore > now` |
| `5` | `0x05` | `"EXPIRED"` | `2` (Fail) | `notAfter < now` |
| `6` | `0x06` | `"SELF_SIGNED"` | `2` (Fail) | Self-signed leaf |
| `7` | `0x07` | `"INVALID_CHAIN"` | `2` (Fail) | Chain build failed |
| `8` | `0x08` | `"REVOKED_CRLSETS"` | `1` (Revoked) | Revoked by CRLSet |
| `9` | `0x09` | `"REVOKED_OCSP"` | `1` (Revoked) | Revoked by OCSP |
| `10` | `0x0a` | `"REVOKED_CRLITE"` | `1` (Revoked) | Revoked by CRLite |
| `11` | `0x0b` | `"SIGNED_WITH_SHA1"` | `2` (Fail) | Weak SHA-1 signature |
| `12` | `0x0c` | `"BLACKLISTED_ROOT"` | `2` (Fail) | Root CA blocklisted |
| `13` | `0x0d` | `"PINNING_ERROR"` | `2` (Fail) | Static pin mismatch |
| `14` | `0x0e` | `"CT_SCT_CONSTRAINTS_FAILED"` | `2` (Fail) | CT constraints violated *(corrected from old `26` typo)* |
| `15` | `0x0f` | `"OCSP_HAVE_URL"` | `0` (Allow) | Async OCSP URL available |
| `16` | `0x10` | `"OCSP_INVALID_RESPONSE"` | `2` (Fail) | Malformed OCSP response |
| `17` | `0x11` | `"OCSP_REQUEST_FAILED"` | `2` (Fail) | OCSP HTTP fetch failed |
| `18` | `0x12` | `"AIA_FETCH_HAVE_URL"` | `2` (Fail) | Intermediate AIA fetch needed |
| `19` | `0x13` | `"AIA_FETCH_FAILED"` | `2` (Fail) | Intermediate AIA fetch failed |
| `20` | `0x14` | `"CT_NO_SCT"` | `2` (Fail) | Missing CT SCT |
| `21` | `0x15` | `"CT_SCT_DECODE_FAILED"` | `2` (Fail) | Corrupt SCT encoding |
| `22` | `0x16` | `"CT_SCT_VERIFICATION_FAILED"` | `2` (Fail) | SCT signature invalid |
| `23` | `0x17` | `"CT_SCT_BAD_TIMESTAMP"` | `2` (Fail) | SCT timestamp invalid |
| `24` | `0x18` | `"CT_SCT_BAD_LOG_ID"` | `2` (Fail) | Unknown CT log ID |
| `25` | `0x19` | `"CT_SCT_POLICY_CHECK_FAILED"` | `2` (Fail) | CT policy unmet |

#### D. Complete Bundled EV Policy OID Table (`0x180706388` — All `17` OIDs Verified Directly)
`0: 1.3.6.1.4.1.6449.1.2.1.5.1` (Sectigo/Comodo) | `1: 2.16.840.1.114413.1.7.23.3` (GoDaddy) | `2: 2.16.840.1.114414.1.7.23.3` (Starfield) | `3: 2.23.140.1.1` (CA/B Forum EV) | `4: 2.16.578.1.26.1.3.3` (Buypass) | `5: 1.2.616.1.113527.2.5.1.1` (Certum) | `6: 1.3.6.1.4.1.14777.6.1.1` (Izenpe) | `7: 1.3.6.1.4.1.14777.6.1.2` (Izenpe) | `8: 1.3.6.1.4.1.7879.13.24.1` (Camerfirma) | `9: 1.3.6.1.4.1.40869.1.1.22.3` (TWCA) | `10: 1.3.6.1.4.1.4788.2.202.1` (D-Trust) | `11: 1.3.159.1.17.1` (Actalis) | `12: 2.16.840.1.114412.2.1` (DigiCert) | `13: 1.3.6.1.4.1.8024.0.2.100.1.2` (QuoVadis) | `14: 2.16.156.112554.3` (WoSign) | `15: 2.16.756.5.14.7.4.8` (SwissSign) | `16: 1.2.156.112559.1.1.6.1` (GDCA).

#### E. SQLite `evhosts` Schema & `certutil` CLI
- `CREATE TABLE IF NOT EXISTS evhosts ( id INTEGER PRIMARY KEY AUTOINCREMENT, host VARCHAR(255) UNIQUE );`
- NSS `certutil.exe`: Check `-L -a -n <name> -o <out> -d <dbDir>` | Install `-A -t TCu -i <der> -n <name> -d <dbDir>` | Remove `-D -n <name> -d <dbDir>` (`sql:<dir>` for `cert9.db`, `<dir>` for `cert8.db`).
- CRLite updater: `adg_crlitedb_update @ 0x1802277a0` (retry cap `4`).

### 3. Control Flow, State Machine & Diagrams

```mermaid
flowchart TD
    A["Server X.509 Chain"] --> B["Extract SCTs (embedded / TLS ext / OCSP)"]
    B --> C["Build Chain (CryptoAPI + 121 fallback roots; AIA if incomplete)"]
    C --> D["Validate Hostname / Validity / SHA-1 / Root Blacklist / Pins"]
    D -- Fail --> F["Action 2 (Fail)"]
    D -- Pass --> E["CT SCT Policy & CRLSet Check"]
    E -- Revoked --> R["Action 1 (Revoked)"]
    E -- Pass --> G["Local CRLite Query (issuerSpkiSha256, serial, scts)"]
    G -- "1: Not Revoked" --> I["Skip Online OCSP"]
    G -- "2: Revoked" --> R
    G -- "3/4: Uncovered" --> H["Verify Stapled OCSP / Async OCSP HTTP (if enabled)"]
    H -- Revoked --> R
    H -- Valid --> I
    I --> J{"Matches 17 EV OIDs?"}
    J -- Yes --> K["Cache in SQLite evhosts -> EV Bypass Policy"]
    J -- No --> L["Action 0 (Allow) -> Mint Leaf Cert"]
```

```text
function verify_server_cert(chain, hostname, verifier):
    if not verifier.initialized: return (1, FAIL)
    scts = extract_scts(chain, tls_ext, stapled_ocsp)
    res = build_and_validate_chain(chain, hostname, verifier.mozilla_121_roots)
    if res != OK: return (res, FAIL)                   // codes 3..7, 11..13
    if not check_ct_policy(scts, verifier.ct_logs): return (25, FAIL)
    if is_revoked_crlset(chain.leaf): return (8, REVOKED)
    cr = crlite_query(chain.issuer_spki_sha256, chain.serial, scts)
    if cr == 2: return (10, REVOKED)
    if cr != 1:                                        // uncovered -> fallback OCSP
        ocsp_rc = verify_stapled_or_async_ocsp(chain)
        if ocsp_rc == REVOKED: return (9, REVOKED)
    if matches_any_ev_oid(chain.leaf, EV_17_OIDS):
        evhosts_db_insert(hostname)
    return (0, ALLOW)
```

### 4. Edge Cases, Workarounds & Failure Modes

| Condition / Failure | Observed Handling / Fallback | Impact if Omitted |
|---|---|---|
| Firefox uses separate NSS DB | Scans Firefox/Pale Moon/Cyberfox `cert9.db`/`cert8.db` via `certutil -A -t TCu` | Firefox rejects all HTTPS MITM sites |
| CRLite covers cert (`1` or `2`) | Skips online OCSP roundtrip completely | Slow TLS handshakes & OCSP privacy leaks |
| Intermediate cert missing from server | Emits `AIA_FETCH_HAVE_URL (18)` for async intermediate fetch | Legit sites with incomplete chains fail |
| EV certificate site | Cached in `evhosts` and bypassed when `FilterEvCertificates == false` | Breaks banking/strict EV sites |

### 5. Clean-Room Open-Source Design Spec
- Generate per-install **ECDSA P-256** (or RSA-2048 fallback) Root CA (`<= 10 yr`, `pathlen:0`) + ephemeral ECDSA P-256 leaf certs (never share a static leaf key); install via `CertOpenStore(LOCAL_MACHINE, "Root")` + Firefox policy `ImportEnterpriseRoots=1` (`certutil` fallback); use upstream Mozilla Remote Settings CRLite directly (no `*.adtidy.org` mirrors) and Chromium/Apple CT `log_list.json`.

### 6. Verification Test Vectors & Acceptance Criteria

| Test Vector | Input | Expected Output |
|---|---|---|
| Valid CA + key | 2048-bit RSA CA & matching key | `ValidateCaCertAndKey == 0` |
| Mismatched key | Valid CA + unrelated RSA key | `ValidateCaCertAndKey == 4` |
| Revoked via CRLite | Cert returning `2` from `crlite_query` | Code `10 (REVOKED_CRLITE)`, action `1` (skips OCSP) |
| CT constraints fail | Code `14` | `"CT_SCT_CONSTRAINTS_FAILED"`, action `2` |
| OCSP URL present | Code `15` | `"OCSP_HAVE_URL"`, action `0` (triggers async fetch) |

### 7. UI / AI Studio Contract
- **Config Keys:** `filterEvCertificates: bool`, `alwaysFilterEvDomains: string[]`, `ocspCheckEnabled: bool`, `enforceCertificateTransparency: bool`, `rootCertificateName: string`.
- **Actions:** `ReinstallSslCertificate()`, `PerformCrliteUpdate()`.

### 8. Open Questions, Known Gaps & Hand-Off Notes
- Proprietary `crlite-records.adtidy.org` / `crlite-attach.adtidy.org` URLs are excluded from the OSS design. No `UNVERIFIED` enum codes remain — all `26` (`0..25`) codes and all `17` EV OIDs are verified straight from binary bytes.

---

## Micro-Phase `3.2` — Proxy Connection Dispatch, NF Handler & Per-App/Domain Exclusions
- **Status:** `[x] Verified` | **Depth:** `Spec Ready`
- **Targets:** `AdguardCore.dll` (`sha256: 46326c682c582db1...`), `AdguardNetLibWfp.dll` (`sha256: 223ad4a3068e4201...`), `Adguard.Core.dll` (`sha256: 960158ce18dee30f...`), `Adguard.Service.dll` (`sha256: 8af2904c6aad7723...`)

### 1. Observed Anchors & Symbol Map

| Ghidra Symbol | Semantic Name | Binary | Signature / Purpose | Verification Source |
|---|---|---|---|---|
| `FUN_180092cd0` / `FUN_1800c0570` / `FUN_1800c6550` / `FUN_1800c9720` | `AgWinProxyServerCtor` / `AgProxyServerCtor` / `Init` / `Start` | `AdguardCore.dll` | `0x560`-byte server, `4`-thread core pool, `LocalApiServer`, ECH factory | Ghidra decompile |
| `FUN_180084d90` / `FUN_1800a8ab0` | `AgNfHandlerCtor` / `AgNfHandlerSetMode` | `AdguardCore.dll` | Transitions `AGNFH_MODE_IDLE (-1)` → `Redirect (0)` / `OnTheFly (1)` | Ghidra decompile |
| `FUN_1800957f0` / `FUN_1800988e0` / `FUN_180094ae0` / `FUN_180094ec0` | `StartProxyListeners` / `StartEventLoopGroup` / `BindIpv6Any` / `BindIpv4Any` | `AdguardCore.dll` | Dual `[::]:port` → fallback `0.0.0.0:port` + `ManualProxyPort` | Ghidra decompile |
| `FUN_180095fc0` / `FUN_180097550` / `FUN_180096b40` | `OnClientAccept` / `OnRedirectedAccept` / `OnManualProxyAccept` | `AdguardCore.dll` | Redirected vs `"manual_proxy"` listener dispatch | Ghidra decompile |
| `FUN_1800a6830` / `FUN_1800a7490` | `LookupRedirectMap` / `GetRedirectedConnInfo` | `AdguardCore.dll` | Map lookup → fallback `WSAIoctl(0x980000dd)` + `GetExtendedTcpTable` | Ghidra decompile |
| `FUN_1800aae20` / `FUN_1800aaf00` / `FUN_1800aaff0` / `FUN_1800acff0` | `DecideTcpMode` / `CheckLoopbackSelfPid` / `GetLoopbackTargetPid` / `IsFilteredAppRbTree` | `AdguardCore.dll` | Mode check, loopback double-MITM guard | Ghidra decompile |
| `FUN_18009f8a0` / `FUN_1800aed40` / `FUN_1800ab8f0` / `FUN_180099850` / `FUN_1800ad480` | `TcpConnected` / `CompleteTcpRedirect` / `UdpSendHandler` / `ClassifyUdp` / `DropRejectedUdp` | `AdguardCore.dll` | Post-connect loop guard, reachability completion, WARP DNS bypass, UDP filter | Ghidra decompile |
| `FUN_1800c46f0` / `FUN_1800c7c60` / `FUN_1800c5370` / `FUN_1800c0330` | `EvalNetworkRules` / `LogAndCloseRejected` / `StartOutboundConnect` / `DialUpstream` | `AdguardCore.dll` | `$network` rule override (`FA_REJECT`/`FA_BYPASS`) & async dial | Ghidra decompile |
| `FUN_1800bf670` / `FUN_180139650` / `FUN_180136fb0` | `ProfilerStubWrap` / `CreateWorkerPool` / `IsLoopbackAddr` | `AdguardCore.dll` | Dev-flag `0x10` profiler wrap, `4`-thread pool, loopback check | Ghidra decompile |
| `FUN_18014be00` / `FUN_1800ccbd0` | `AgProtoDetector` / `AgEchConfigFactoryCtor` | `AdguardCore.dll` | Protocol classifier `0..10`; ECH factory `{5s, 30s, 3600s, 1000}` | Ghidra decompile |
| `FUN_180145520` / `FUN_180145e30` / `FUN_180147810` | `ReachabilityCheckAddr` / `ReachabilityCacheLookup` / `ReachabilityInit` | `AdguardCore.dll` | Happy Eyeballs guard (pending flag `0x40`) | Ghidra decompile |
| `FUN_180003580` | `WriteRingCommand` | `AdguardNetLibWfp.dll` | Writes completion command into `256 KiB` ring | Ghidra decompile |
| `DAT_180974020` / `1c0` / `270` / `0d0` | `g_proxyAddrV4` / `V6` / `g_dnsAddrV4` / `V6` | `AdguardCore.dll` | Loopback redirect target endpoints | Ghidra decompile |
| `DAT_1809740c9` / `0ca` / `1a0` / `1b0` / `1b8` / `410` / `458` / `460` / `4e0` | `g_filterDnsTransparently` / `g_warpDnsWorkaround` / `g_filteredAppsTree` / `g_selfPid` / `g_driverType` / `g_tdiPortTable` / `g_dnsProxyPid` / `g_redirectMap` / `g_proxyablePorts` | `AdguardCore.dll` | Global NF handler state & caches | Ghidra decompile |

### 2. Byte-Level Data Structures, Enums & Wire/IPC Contracts
- **Proxy States (`0x1805d4440`):** `0: STATE_NONE`, `1: STATE_INIT`, `2: STATE_STARTED`, `3: STATE_STOPPING`, `4: STATE_STOPPED`.
- **`AGProxyServerStartStatus` (`0x1805d0000`):** `0: PSSS_OK`, `1: PSSS_ERROR`, `2: PSSS_INVALID_CA_CERT_OR_KEY`, `3: PSSS_PORT_ALREADY_IN_USE`, `4: PSSS_CALLER_ERROR` (`AGSCS_*: 0=OK,1=INVALID,2=ERROR`), `5: PSSS_EVENT_LOOP_ERROR`, `6: PSSS_LISTEN_ACCESS_DENIED`.
- **`AGNFH_MODE_*`:** `-1=IDLE`, `0=REDIRECT`, `1=ON_THE_FLY`.
- **`AGPROTO_*` (`11` Values, `0..10`):** `0=TCP`, `1=UDP`, `2=STUN_TURN`, `3=GQUIC`, `4=TLS`, `5=HTTP1`, `6=HTTP2`, `7=IQUIC`, `8=HTTP3`, `9=OTHER`, `10=EOF`.
- **`AGFilterAction`:** `0=FA_DEFAULT`, `1=FA_BYPASS`, `2=FA_BYPASS_HTTPS`, `3=FA_REJECT`.
- **`NF_EventHandler` Jump Table (`0x180950070`):** `+0x10 tcpConnectRequest (0x18009e710)`, `+0x18 tcpConnected (0x18009f8a0)`, `+0x20 tcpClosed (0x1800a0ae0)`, `+0x28 tcpReceive (0x1800a10e0)`, `+0x30 tcpSend (0x1800a1950)`, `+0x38 tcpCanReceive (0x1800a21c0)`, `+0x40 tcpCanSend (0x1800a2560)`, `+0x58 udpClosed (0x1800a2900)`, `+0x60 udpReceive (0x1800a2b30)`, `+0x68 udpSend (0x1800a2c90)`.
- **Default `ExcludedIpRangesList`:** IPv4 `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `224.0.0.0/3`, `255.255.255.255/32`; IPv6 `fc00::/7`, `ff00::/8`.
- **Installer Exclusions (`InstallerPathExclusions`):** `%TEMP%`, `%TMP%`, `Path.GetTempPath()`, `Package Cache`, `\AppData\Local\Temp\`, `\Windows\Temp\Package Cache\`.
- **Managed Exports (`AdguardCore.dll`):** `adg_proxy_{create,start,close,prepare_for_reconfig,properties,reconfig_filtering}`, `nf_initAG`, `AGNFHandler{SetOptions,SetLocalApiRedirected,SetWarpDnsWorkaround}`.

### 3. Control Flow, State Machine & Diagrams

```mermaid
sequenceDiagram
    participant Drv as WFP Driver
    participant NF as AGNFHandler
    participant RT as ReachabilityTester
    participant Pxy as AGProxyServer
    participant CB as ProxyServerCallbackHandler

    Drv->>NF: tcpConnectRequest (dst, src, pid)
    NF->>NF: Bypass self PID, DNS PID, proxy/DNS addrs, loopback filtered-app target
    alt Transparent DNS Redirect (dst_port==53)
        NF-->>Drv: Rewrite remoteAddr -> local DNS proxy
    else Reachability Check
        NF->>RT: ReachabilityCacheLookup(dst)
        alt UNKNOWN (4)
            NF-->>Drv: Set NF_TCP_CONN_INFO flag 0x40 (IO_PENDING)
            RT-->>NF: CompleteTcpRedirect(result)
        end
        alt REACHABLE (0)
            NF-->>Drv: Rewrite remoteAddr -> 127.0.0.1/[::1]:ListenPort + cache map
        else UNREACHABLE/REFUSED/TIMED_OUT (1..3)
            NF-->>Drv: Flag 1 -> OS rejects natively (IOCTL 0x2201a0)
        end
    end
    Pxy->>Pxy: accept() -> LookupRedirectMap else WSAIoctl(0x980000dd) + GetExtendedTcpTable
    Pxy->>CB: OnNewConnection (Installer/Tor/App/HTTPS rules)
    Pxy->>Pxy: EvalNetworkRules ($network can upgrade to FA_BYPASS/FA_REJECT)
    Pxy->>Pxy: DialUpstream or LogAndCloseRejected
```

- **UDP WARP Bypass:** If `g_warpDnsWorkaround` is enabled, `dst_port == 53`, `len >= 13`, and `payload[12..min(len,512)]` contains `\x08warp-svc`, bypass immediately via `nf_udpPostSend`.

```text
function on_tcp_connect_request(conn):
    if conn.pid == g_selfPid or conn.pid == g_dnsProxyPid:
        return allow_unfiltered(conn)
    if is_proxy_or_dns_listener_addr(conn.dst):
        return allow_unfiltered(conn)
    if is_loopback(conn.dst) and is_filtered_app_pid(get_loopback_target_pid(conn.dst)):
        return allow_unfiltered(conn)                  // prevent double-MITM
    if g_filterDnsTransparently and conn.dst.port == 53:
        return redirect(conn, g_dnsProxyAddr)
    state = reachability_cache_lookup(conn.dst)
    if state == UNKNOWN (4):
        mark_flag(conn, 0x40)                          // IO_PENDING; complete asynchronously
        reachability_probe_async(conn.dst, cb=complete_tcp_redirect)
        return PENDING
    if state in (UNREACHABLE, REFUSED, TIMED_OUT):
        return block_native_error(conn, flag=1)        // preserve Happy Eyeballs
    redirect_map[conn.src.port] = { orig_dst: conn.dst, conn_id: conn.id }
    return redirect(conn, g_proxyListenAddr)
```

### 4. Edge Cases, Workarounds & Failure Modes

| Condition / Failure | Observed Handling / Fallback | Impact if Omitted |
|---|---|---|
| Blind redirect of offline host | Probes reachability first (`0x40` pending); aborts with flag `1` if unreachable | Proxy falsely sends `SYN+ACK` on localhost, breaking Happy Eyeballs |
| Loopback IPC between two filtered apps | `GetExtendedTcpTable` checks target PID in `g_filteredAppsTree` and bypasses | Double-MITM breaks localhost IPC |
| Cloudflare WARP DNS queries | Exempts UDP `:53` matching `\x08warp-svc` | Breaks WARP tunnel connectivity |
| Dual-stack bind failure on `[::]` | Falls back to `AF_INET 0.0.0.0:ListenPort` | Proxy fails to start on IPv6-disabled hosts |
| Temp installer executables | `InstallerPathExclusions` skips without adding to app list | Clutters UI app list with transient setup EXEs |

### 5. Clean-Room Open-Source Design Spec
- Dual-stack listener (`[::]` with `0.0.0.0` fallback) + optional `manual_proxy` listener, configurable I/O threads + `4`-thread worker pool, pre-redirect reachability probe with `1 s` coalescing, explicit exclusion precedence `[Self/DNS/Loopback → Installer/Tor → App Policy → $network Rules]`.

### 6. Verification Test Vectors & Acceptance Criteria

| Test Vector | Input | Expected Output |
|---|---|---|
| WARP DNS bypass | UDP `:53` containing `\x08warp-svc` with workaround ON | Bypassed immediately via `nf_udpPostSend` |
| Unreachable IP | TCP `:443` to blackholed IP | Flag `0x40` pending → `TIMED_OUT` → flag `1` (native OS error) |
| Manual proxy accept | Connection to `ManualProxyPort` | Tagged `"manual_proxy"`, routed via `OnNewConnection` |
| `$network` override | App `FA_DEFAULT` + `$network` rule blocking IP | Upgraded to `FA_REJECT (3)`, logged and closed |

### 7. UI / AI Studio Contract
- **Config Keys:** `listenPort: uint16`, `manualProxyPort: uint16`, `numThreads: uint32`, `filterDnsTransparently: bool`, `warpDnsWorkaround: bool`, `excludedIpRanges: string[]`.
- **Enums:** `AGProxyServerStartStatus (0..6)`, `AGFilterAction (0..3)`.

### 8. Open Questions, Known Gaps & Hand-Off Notes
- **`UNVERIFIED`:** Exact default numeric value of `NumThreads` passed by `Adguard.Service.dll` when user leaves thread count uncustomized.

---

## Micro-Phase `3.3` — BoringSSL TLS Engine, Post-Quantum KeyShares, ALPN & ECH Config Fetcher
- **Status:** `[x] Verified` | **Depth:** `Spec Ready`
- **Targets:** `AdguardCore.dll` (`sha256: 46326c682c582db1...`), `Adguard.Core.dll` (`sha256: 960158ce18dee30f...`)

### 1. Observed Anchors & Symbol Map

| Ghidra Symbol | Semantic Name | Binary | Signature / Purpose | Verification Source |
|---|---|---|---|---|
| `FUN_180205eb0` | `SslSessionFactory` | `AdguardCore.dll` | Creates paired upstream/downstream `SSL_CTX`/`SSL*` with `0x2000`B memory BIOs | Ghidra decompile |
| `FUN_180210dc0` | `MirrorPqKeyShare` | `AdguardCore.dll` | Matches ClientHello groups against `[0x11ec, 0x6399]` and injects upstream | Ghidra decompile |
| `FUN_1802143a0` / `212420` / `2190c0` | `DownstreamSessNew` / `Get` / `Remove` | `AdguardCore.dll` | External downstream session cache (`DAT_180990840`) | Ghidra decompile |
| `FUN_1802162b0` / `FUN_1802107e0` | `ParseClientHello` / `DecodeOnlySniInspect` | `AdguardCore.dll` | Extracts SNI, ESNI, ECH, ALPN, ALPS, GREASE, SCT, versions, ciphers, cert-comp | Ghidra decompile |
| `FUN_18021acc0` / `2145f0` / `2193b0` | `FilterAlpn` / `OnUpstreamNegotiated` / `MirrorAlps` | `AdguardCore.dll` | Clamps ALPN to `{h2, http/1.1}`, mirrors ALPS, adapts TLS 1.2 `h2` ciphers | Ghidra decompile |
| `FUN_180215400` / `FUN_18020e3f0` | `OnUpstreamHandshakeError` / `PostSslException` | `AdguardCore.dll` | Handles `certificate_required` / `SSL_R_ECH_REJECTED (0x13f)` / `OT_SSL_EXCEPTION` | Ghidra decompile |
| `FUN_1800cb1b0` / `FUN_1800d6700` / `FUN_18010e070` | `EchConfigFactoryLookup` / `EchFetcherSendHttpsQuery` / `ParseSvcbHttpsRr` | `AdguardCore.dll` | LRU cache + TCP `ldns` `TYPE HTTPS (0x41)` query to `LocalDnsProxyTcpPort` | Ghidra decompile |
| `FUN_180214090` / `214e20` / `211e90` / `20ee50` | `EmitEchLookup` / `ApplyEchConfig` / `VerifyEchFallbackCert` / `CacheEchRetryConfig` | `AdguardCore.dll` | `OT_SSL_LOOKUP_ECH_CONFIG_LIST (0x6e)` & retry cache (`0x6f`) | Ghidra decompile |
| `FUN_18021e1d0` / `21de90` / `21e8d0` / `205730` | `CertVerifierBind` / `CheckEvOid` / `QueueAsyncVerify` / `RunCertVerify` | `AdguardCore.dll` | EV check (`NID 0x59`), async `DPCR_SUSPEND (4)` chain verify | Ghidra decompile |
| `FUN_18022e690` / `22c160` / `22bd90` / `23a840` | `BindCaStore` / `SetEnforceCt` / `MatchEvOid` / `CertVerifyWorker` | `AdguardCore.dll` | Verifier config and worker | Ghidra decompile |
| `FUN_1801fd160` / `1fc8f0` / `1fdc90` / `1fdbb0` / `1fe310` | `GetOrMintLeafCert` / `ComputeLeafCacheKey` / `LookupLeafCache` / `LoadCa` / `PersistLeafCert` | `AdguardCore.dll` | Thread-safe leaf cache (`mutex +0x200`) | Ghidra decompile |
| `FUN_1801fbed0` / `1fb140` / `1fc5e0` / `1fc650` / `1fc770` / `1fbdd0` | `SynthesizeLeaf` / `SignLeaf` / `GenEcdsaKey` / `KeyHelper` / `GenRsa2048Key` / `CloneExtensions` | `AdguardCore.dll` | ECDSA (`NID 0x198`) or RSA-2048 leaf matching upstream; clones NIDs `0x55`, `0x57`, `0x191`, `0x7e` | Ghidra decompile |
| `FUN_1804892d0` / `48aa80` / `48ab50` / `48ee00` / `48ee50` / `48ee90` / `492ea0` | `SSL_add_alps` / `SSL_set_alps` / `SSL_set_cipher_list` / `SSL_get0_ech_retry_configs` / `SSL_get0_ech_name_override` / `SSL_set1_ech_config_list` / `SSL_set_session` | `AdguardCore.dll` | BoringSSL API wrappers | Ghidra decompile |
| `DAT_180990840` / `DAT_180990950` | `g_downstreamSessCache` / `g_upstreamSessCache` | `AdguardCore.dll` | Separate client/server TLS session caches | Ghidra decompile |

### 2. Byte-Level Data Structures, Enums & Wire/IPC Contracts
- **Supported Groups & PQ KeyShares:** Classical `0x001d` (X25519), `0x0017` (P-256), `0x0018` (P-384), `0x0019` (P-521); PQ mirrored `[0x11ec (X25519MLKEM768), 0x6399 (X25519Kyber768Draft00)]` (BoringSSL also registers `0x0202` `MLKEM1024`).
- **`SFS_*` States (`9`):** `0=NONE`, `1=COMPLETE_DECODE_ONLY_CLIENT_HANDSHAKE`, `2=LOOKUP_ECH_CONFIG_LIST`, `3=CLIENT_HANDSHAKE`, `4=CLIENT_HANDSHAKE_COMPLETE_CERT_VERIFICATION`, `5=CLIENT_HANDSHAKE_CERT_VERIFIED`, `6=CLIENT_HANDSHAKE_CERT_GENERATED`, `7=SERVER_HANDSHAKE`, `8=DATA_EXCHANGE`.
- **Key `OT_SSL_*` Objects (`0x65..0x72`, `14` total):** `0x68` `SERVER_CERTIFICATE`, `0x69` `EXCEPTION`, `0x6e` `LOOKUP_ECH_CONFIG_LIST`, `0x6f` `CACHE_RETRY_ECH_CONFIG_LIST`, `0x70` `SWITCH_TO_DECODE_ONLY`, `0x71` `CHECK_DISABLE_DPI_OPTIONS`, `0x72` `GET_ADD_TRUSTED`.
- **TLS 1.2 `h2` Cipher Adaptation:** ECDSA (`EVP_PKEY NID 0x198`) → `"ECDHE+aECDSA+AESGCM"`; RSA → `"ECDHE+aRSA+AESGCM"`.
- **`TlsInfoEventArgs` (`Adguard.Core.dll`):** `SessionId: UInt64`, `Certificate: X509Certificate2`, `TlsVersion: Int32`, `Cipher: String`, `Ech: Boolean`, `Quic: Boolean`.
- **Leaf Cert Fallback Validity:** `180` days (`0xb4`) when copying upstream validity fails; cloned NIDs: `0x55` (SAN), `0x57` (BasicConstraints), `0x191` (AuthorityInfoAccess/AKI), `0x7e` (EKU).

### 3. Control Flow, State Machine & Diagrams

```mermaid
stateDiagram-v2
    [*] --> SFS_NONE
    SFS_NONE --> SFS_COMPLETE_DECODE_ONLY_CLIENT_HANDSHAKE : decode-only / ESNI
    SFS_NONE --> SFS_LOOKUP_ECH_CONFIG_LIST : ECH enabled & SNI present
    SFS_NONE --> SFS_CLIENT_HANDSHAKE : no ECH
    SFS_LOOKUP_ECH_CONFIG_LIST --> SFS_CLIENT_HANDSHAKE : HTTPS RR (TYPE 65) / cache hit
    SFS_CLIENT_HANDSHAKE --> SFS_CLIENT_HANDSHAKE : ECH rejected (0x13f) -> cache retry after verify
    SFS_CLIENT_HANDSHAKE --> SFS_CLIENT_HANDSHAKE_COMPLETE_CERT_VERIFICATION : DPCR_SUSPEND (4)
    SFS_CLIENT_HANDSHAKE_COMPLETE_CERT_VERIFICATION --> SFS_CLIENT_HANDSHAKE_CERT_VERIFIED : chain OK
    SFS_CLIENT_HANDSHAKE_CERT_VERIFIED --> SFS_CLIENT_HANDSHAKE_CERT_GENERATED : leaf synthesized
    SFS_CLIENT_HANDSHAKE_CERT_GENERATED --> SFS_SERVER_HANDSHAKE : downstream TLS accept
    SFS_SERVER_HANDSHAKE --> SFS_DATA_EXCHANGE : ALPN {h2, http/1.1} + ALPS mirrored
    SFS_DATA_EXCHANGE --> [*]
```

```text
function mirror_pq_keyshare_and_alpn(client_hello, upstream_ssl, downstream_ssl):
    pq_groups = [0x11ec, 0x6399]                       // X25519MLKEM768, X25519Kyber768Draft00
    selected = [g for g in client_hello.groups if g in pq_groups]
    if selected.non_empty:
        SSL_set1_groups(upstream_ssl, selected + [0x001d, 0x0017, 0x0018, 0x0019])
    alpn = [p for p in client_hello.alpn if p in ("h2", "http/1.1")]
    SSL_set_alpn_protos(upstream_ssl, alpn)
    if not tls13_enabled:
        SSL_set_max_proto_version(upstream_ssl, 0x0303)
    if client_hello.has_sni and ech_enabled:
        ech_list = ech_cache_or_fetch_https_rr(client_hello.sni)
        if ech_list != null:
            SSL_set1_ech_config_list(upstream_ssl, ech_list)
```

### 4. Edge Cases, Workarounds & Failure Modes

| Condition / Failure | Observed Handling / Fallback | Impact if Omitted |
|---|---|---|
| Client sends legacy ESNI | Immediate bypass (`"Not filtering this TLS connection because of ESNI"`) | Breaks handshake |
| Server requires mTLS (`certificate_required`) | Posts `OT_SSL_EXCEPTION (0x69)` to bypass future MITM | Breaks corporate/client-cert sites |
| ECH config stale (`SSL_R_ECH_REJECTED = 0x13f`) | Verifies fallback public-name cert, caches retry config (`0x6f`), reconnects | Hard handshake failure on Cloudflare/ECH sites |
| Browser offers `X25519MLKEM768` | Mirrors `0x11ec` upstream | TLS fingerprint mismatch / PQ downgrade |

### 5. Clean-Room Open-Source Design Spec
- Use Rustls + `aws-lc-rs`/BoringSSL with separate client/server session caches, PQ mirroring (`0x11ec`), ALPN clamped to `{h2, http/1.1}`, async DNS `HTTPS (TYPE 65)` ECH fetcher with TTL LRU cache, and verified-only retry caching.

### 6. Verification Test Vectors & Acceptance Criteria

| Test Vector | Input | Expected Output |
|---|---|---|
| PQ mirroring | ClientHello offers `[0x6399, 0x11ec, 0x001d]` | Upstream selects `0x11ec` (`X25519MLKEM768`) first |
| ECH rejection retry | Upstream returns `SSL_R_ECH_REJECTED (0x13f)` with valid fallback cert | Retry config cached & second handshake succeeds |
| TLS 1.3 disabled | `FF_SSL_TLS_13_SUPPORT` bit `8` off | `0x304` clamped to `0x303` |
| mTLS alert | Server sends `certificate_required` | `OT_SSL_EXCEPTION` emitted; subsequent conn bypasses |

### 7. UI / AI Studio Contract
- **Config Keys:** `httpsFilteringEnabled: bool`, `useTls13: bool`, `echClientEnabled: bool`, `http3FilteringEnabled: bool`, `httpsMode: "Whitelist" | "Blacklist"`, `whitelist: string[]`, `blacklist: string[]`.
- **Event DTO:** `TlsInfoEventArgs` (`SessionId`, `Certificate`, `TlsVersion`, `Cipher`, `Ech`, `Quic`).

### 8. Open Questions, Known Gaps & Hand-Off Notes
- **`UNVERIFIED`:** Exact names of non-ECH `OT_SSL_*` enum entries in `0x65..0x67`, `0x6a..0x6d` (only `0x68`, `0x69`, `0x6e..0x72` were logged directly).

---

## Micro-Phase `3.4` — Processing Chain, HTTP/1.1, HTTP/2, HTTP/3 (`ngtcp2`), WebSockets, Compression & HAR
- **Status:** `[x] Verified` | **Depth:** `Spec Ready`
- **Targets:** `AdguardCore.dll` (`sha256: 46326c682c582db1...`), `Adguard.Core.dll` (`sha256: 960158ce18dee30f...`)

### 1. Observed Anchors & Symbol Map

| Ghidra Symbol | Semantic Name | Binary | Signature / Purpose | Verification Source |
|---|---|---|---|---|
| `FUN_1800d9f60` / `db8e0` / `da0e0` / `dd100` / `d9520` | `MakeUnitChain` / `DispatchForward` / `DispatchBackward` / `VtableDirCall` / `RemoveDoneUnit` | `AdguardCore.dll` | Bidirectional unit chain state machine | Ghidra decompile |
| `FUN_1800d0b20` / `d2a00` / `d3010` | `InitConnContext` / `BuildHttpAdapter17` / `FillConnInfo` | `AdguardCore.dll` | Connection context & 17-slot HTTP callback adapter | Ghidra decompile |
| `FUN_1800e4520` / `ef420` / `f2e20` / `e8580` / `e7030` / `e7bd0` / `f19c0` | `HttpUnitCtor` / `ProcessRequest` / `SendRequest` / `AsyncConnect` / `HandleProcessedStream` / `ForwardRawPacket` / `QueuePacket` | `AdguardCore.dll` | HTTP processing unit lifecycle | Ghidra decompile |
| `FUN_18010a040` / `10b3c0` / `10d780` / `10dce0` / `3800a0` | `QuicOnInitial` / `ParseQuicSniAlps` / `ReassembleCryptoFrames` / `InitQuicH3Ssl` / `SendQuicRetry` | `AdguardCore.dll` | QUIC/HTTP/3 interception & Retry (`<= 0x20` CRYPTO cap) | Ghidra decompile |
| `FUN_180125130` / `125240` / `126ce0` / `127020` / `12f520` | `HttpSessionDispatch` / `Feed` / `H2Feed` / `Nghttp2Init` / `Http1Feed` | `AdguardCore.dll` | `http_session` protocol `1`/`2`/`3` multiplexer | Ghidra decompile |
| `FUN_180120710` / `1215e0` / `121950` / `11bf90` / `11cf30` | `H3SessionInit` / `H3FeedPacket` / `Nghttp3Setup` / `MapNgtcp2Err` / `Ngtcp2Callbacks` | `AdguardCore.dll` | `ngtcp2`/`nghttp3` session & `+1000` error mapping | Ghidra decompile |
| `FUN_1800f70c0` / `f6d80` / `f6da0` / `1785b0` / `faa40` | `CheckBodyFilter` / `ShouldBuffer` / `IsOver10MiBThreshold` / `FilterBody` / `WireDecompressor` | `AdguardCore.dll` | Enforces `< 0xa00000` (`10 MiB`) body buffer cutoff | Ghidra decompile |
| `FUN_1801199c0` / `119cb0` / `11a510` / `11a460` / `119c60` | `ParseContentEncoding` / `DecompCreate` / `DecompRun` / `DecompDestroy` / `HasZlibHeader` | `AdguardCore.dll` | `zlib`/`deflate`/`gzip`/`br`/`zstd` decoders (`0x2000`B buffers) | Ghidra decompile |
| `FUN_18012d9f0` / `12da30` / `299110` / `2a7a80` | `GzipHeaderSkipperNew` / `Skip` / `BrotliDecoderCreate` / `ZstdDStreamCreate` | `AdguardCore.dll` | Codec helpers | Ghidra decompile |
| `FUN_180118470` / `118ef0` | `CreateCompressor` / `ZlibCompressLoop` | `AdguardCore.dll` | `Accept-Encoding` `q`-weight parser (`deflate`/`gzip` only) | Ghidra decompile |
| `FUN_1801e1700` / `1e19b0` / `1e1d20` / `5c38b0` / `5c39f0` / `5c3ac0` / `1ec320` | `WsValidateUpgrade` / `WsFrameLoop` / `WsBuild101` / `WsComputeAccept` / `WsEncodeFrame` / `WsDecodeFrame` / `AgWebSocketHandler` | `AdguardCore.dll` | RFC 6455 WebSocket upgrade, framing & `$_webSocketDomain_` control | Ghidra decompile |
| `FUN_1805c14c0`..`FUN_1805c1f90` / `FUN_1801ba500` / `FUN_180175760` | `HarStateMachine` / `AgHarWriter` / `RegisterHarWriter` | `AdguardCore.dll` | 8-state (`0..7`) incremental HAR 1.2 JSON writer | Ghidra decompile |

### 2. Byte-Level Data Structures, Enums & Wire/IPC Contracts
- **Chain Enums:** `AGPUS_*`: `0=PROCESSED`, `1=DONE`, `2=ASYNC`, `3=SHUTDOWN`; `AGPRC_*`: `0=CONTINUE`, `1=BLOCK`; `CHAIN_DIR`: `0=FORWARD`, `1=BACKWARD`.
- **`QUIC_ACT`:** `0=OK`, `1=FILTER`, `2=BLOCK`, `3=BYPASS`, `4=ASK_APPLICATION`, `5=HTTP_DOWNGRADE`.
- **`AGRequestBlockedReason`:** `RBR_NONE=0`, `RBR_RULE=1`, `RBR_NETWORK_RULE=2`, `RBR_ESTABLISHED_QUIC=4`, `RBR_HTTP3_DISABLED=8`, `RBR_APP_REJECTED=16`.
- **`HttpVersion`:** `HTTP_VER_0_9=9`, `HTTP_VER_1_0=256`, `HTTP_VER_1_1=257`, `HTTP_VER_2_0=512`.
- **`Content-Encoding` IDs:** `0=identity`, `1=deflate` (raw `-15` fallback), `2=gzip`/`x-gzip`, `3=br`, `4=zstd` (dual `0x2000`B = `8 KiB` buffers).
- **Thresholds & Timeouts:** Body buffer cap `0xa00000` (`10 MiB`); HTTP/2 idle stream timeout `30,000 ms`; `SendRequest` H2 timeout `600,000 ms`; QUIC CRYPTO reassembly cap `0x20` (`32`) packets; `ngtcp2` app error offset `+1000`.
- **`HarConfiguration`:** `HarWriterEnabled: Boolean`, `HarLocation: String`.
- **HAR 1.2 States (`0..7`):** `0` header/entries → `1` entry + request → `2/3` `postData` → `4` response headers → `5/6` body (plain text for `text/*`, `application/json`, `application/javascript`; Base64 otherwise) + sum of valid (`!= -1`) 7 timing phases → `7` finalize.

### 3. Control Flow, State Machine & Diagrams

```mermaid
flowchart TD
    A["Incoming Packet (AGPCDIR_FORWARD / BACKWARD)"] --> B["AGProcessingChain Unit Loop"]
    B --> C{"Unit returns AGPUS_DONE (1)?"}
    C -- Yes --> D["RemoveDoneUnit (zero overhead bypass)"]
    C -- No --> E{"Protocol?"}
    E -- "1: HTTP/1.1" --> F["http_parser (CONNECT / 400 / 421 / 500 / 502)"]
    E -- "2: HTTP/2" --> G["nghttp2 (RB-tree streams, 30s idle, abort CONNECT)"]
    E -- "3: QUIC/H3" --> H{"Http3FilteringEnabled?"}
    H -- No --> I["Block w/ RBR_HTTP3_DISABLED (8) -> H2 Downgrade"]
    H -- Yes --> J["Retry -> reassemble <=32 CRYPTO -> ALPN h3 -> ngtcp2/nghttp3"]
    F --> K["Decompress (zlib/br/zstd, 8 KiB bufs)"]
    G --> K
    J --> K
    K --> L{"Body < 10 MiB (0xa00000)?"}
    L -- Yes --> M["Buffer & FilterBody -> Re-compress (gzip/deflate via q-weight)"]
    L -- No --> N["Stream unbuffered"]
    M --> O["Optional AGHarWriter (8-state HAR 1.2)"]
    N --> O
```

- **WebSockets:** `WsValidateUpgrade` requires `Upgrade: websocket` (9 B), `Connection` containing `upgrade`, and `Sec-WebSocket-Key` (17 B); allocates `0x20a8` B state; replies `HTTP/1.1 101 Switching Protocols` with `SHA-1 + Base64(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")`.

```text
function process_http_response_body(resp, chunk):
    codec = parse_content_encoding(resp.headers["Content-Encoding"])
    decoded = (codec == deflate and not has_zlib_header(chunk))
        ? inflate_raw_minus15(chunk)
        : decompress_stream(codec, chunk, io_buf_size=0x2000)
    if resp.buffered_len + decoded.len >= 0xa00000:    // 10 MiB threshold
        flush_unbuffered(resp, decoded)
        resp.streaming_passthrough = true
        return
    resp.buffer.append(decoded)
    if resp.eof:
        modified = filter_body(resp)
        if modified:
            delete_header(resp, "Content-Length")
            enc = pick_gzip_or_deflate(resp.req.accept_encoding_q_weights)
            return recompress(enc, resp.buffer)
        return resp.buffer
```

### 4. Edge Cases, Workarounds & Failure Modes

| Condition / Failure | Observed Handling / Fallback | Impact if Omitted |
|---|---|---|
| HTTP/3 filtering disabled | Blocks QUIC with `RBR_HTTP3_DISABLED (8)` | Browsers stay on unfiltered HTTP/3 |
| Non-`\x02h3` QUIC ALPN | Bypassed immediately | Breaks non-HTTP/3 QUIC apps/games |
| `deflate` without zlib header | `HasZlibHeader == 0` falls back to `inflateInit2(-15)` | Corrupt body / decode errors |
| Modified `br`/`zstd` response | Re-compressed only as `gzip`/`deflate` honoring `Accept-Encoding` `q > 0` | Clients reject unannounced encoding |
| Response body `>= 10 MiB` | Flushed and streamed unbuffered | High RAM spikes / OOM on large downloads |
| `CONNECT` dispatched on H2 | Asserts and aborts (`line 0x49d`) | Invalid protocol framing crash |

### 5. Clean-Room Open-Source Design Spec
- Async composable pipeline with `Done` short-circuit state; `10 MiB` bounded filter buffer; streaming `gzip`/`deflate`/`br`/`zstd` decode into 8 KiB ring + `gzip`/`deflate` re-encode stripping stale `Content-Length`; explicit `HTTP_DOWNGRADE` when H3 filtering is off.

### 6. Verification Test Vectors & Acceptance Criteria

| Test Vector | Input | Expected Output |
|---|---|---|
| QUIC downgrade | UDP `:443` QUIC Initial with `Http3FilteringEnabled=false` | Blocked with `RBR_HTTP3_DISABLED (8)`; browser retries HTTP/2 |
| Raw deflate fallback | `Content-Encoding: deflate` with raw RFC 1951 bytes | Falls back to `inflateInit2(-15)`, decodes cleanly |
| `10 MiB + 1 B` body | Streaming `text/html` exceeding `0xa00000` | `IsOver10MiBThreshold == 1`; streams without full buffering |
| WebSocket handshake | Valid `Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==` | `101 Switching Protocols` + `Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=` |
| HAR binary body | `image/png` response | Base64-encoded in HAR 1.2 state `5/6` |

### 7. UI / AI Studio Contract
- **Config Keys:** `http3FilteringEnabled: bool`, `harWriterEnabled: bool`, `harLocation: string`.
- **Enums:** `AGRequestBlockedReason (0/1/2/4/8/16)`, `HttpVersion (9/256/257/512)`.

### 8. Open Questions, Known Gaps & Hand-Off Notes
- **Verified — `HarStateMachine` (`0x1805c14c0`) State Dispatch:** State `1` → entry header (`0x1805c1430`); `2 | 3` → `postData` (`0x1805c1b40`); `4` → response headers (`0x1805c1d00`); `5 | 6` → body + finalize (`0x1805c1f90`); state `>= 8` triggers fatal assert at line `0x184`. Exact inner JSON key emission order inside `0x1805c1b40..0x1805c1f90` remains `UNVERIFIED` (standard HAR 1.2 schema used for clean-room design).

---

## Micro-Phase `3.5` — Outbound Proxy (`oproxy`), IP Reachability & Anti-DPI Engine
- **Status:** `[x] Verified` | **Depth:** `Spec Ready`
- **Targets:** `AdguardCore.dll` (`sha256: 46326c682c582db1...`), `Adguard.Core.dll` (`sha256: 960158ce18dee30f...`)

### 1. Observed Anchors & Symbol Map

| Ghidra Symbol | Semantic Name | Binary | Signature / Purpose | Verification Source |
|---|---|---|---|---|
| `FUN_180101660` / `100f30` / `13a100` | `AntiDpiProcessOutgoing` / `AntiDpiDelayFlushCb` / `ScheduleTimer` | `AdguardCore.dll` | First-packet transform dispatch & `splitDelayMs` flush | Ghidra decompile |
| `FUN_180110ef0` / `110a80` / `111350` | `SplitClientHello` / `ResolveSplitPos` / `SplitTlsRecord` | `AdguardCore.dll` | `AGSplitPosition (0..5)` math & 2-record TLS splitter | Ghidra decompile |
| `FUN_18014c150` / `14c0e0` | `IsTlsClientHelloV1` / `V2` | `AdguardCore.dll` | Detects TLS ClientHello packets | Ghidra decompile |
| `FUN_180101160` / `113c80` / `10e9e0` | `IncreaseFirstPacketSize` / `HttpSpaceJuggling` / `SplitPacketAt` | `AdguardCore.dll` | `15×357B` Cookie padding, `"Host: "` space swap, byte split | Ghidra decompile |
| `FUN_180134a10` / `1341a0` / `133120` / `1317a0` | `OproxyCreate` / `OproxyConnect` / `OproxyWriteCb` / `OproxyEventCb` | `AdguardCore.dll` | 15-state outbound proxy machine | Ghidra decompile |
| `FUN_180133370` / `131be0` | `WriteHttpConnectReq` / `ReadHttpConnectResp` | `AdguardCore.dll` | HTTP/HTTPS `CONNECT` (`"HTTP/1"`, requires `200`) | Ghidra decompile |
| `FUN_1801336b0` / `132240` | `WriteSocks4Req` / `ReadSocks4Resp` | `AdguardCore.dll` | SOCKS4 IPv4-only (`"adguard\0"`, reply `0x5a`) | Ghidra decompile |
| `FUN_180133820` / `1324a0` / `133ac0` / `132960` | `WriteSocks5Auth` / `ReadSocks5Auth` / `WriteSocks5Conn` / `ReadSocks5Conn` | `AdguardCore.dll` | SOCKS5 auth (`<=255`B), `CONNECT`/`UDP ASSOCIATE` | Ghidra decompile |
| `FUN_180130d10` / `163e60` | `DelegateToH2Bridge` / `H2OproxyClientRead` | `AdguardCore.dll` | `adguard-h2oproxy` bridge (`0x2000`B req cap, `0x4000`B chunks) | Ghidra decompile |
| `FUN_180166b50` / `167520` | `UdpSockCreate` / `UdpSockOproxyEventCb` | `AdguardCore.dll` | `AGUdpSocket` SOCKS5 UDP relay & packet queueing | Ghidra decompile |
| `FUN_180147810` / `145520` / `1466a0` / `144e00` / `1473e0` / `1443b0` | `ReachInit` / `CheckAddress` / `Deinit` / `CancelAll` / `FlushCache` / `TrackFtpCtrl` | `AdguardCore.dll` | Coalesced (`1 s`) reachability tester | Ghidra decompile |
| `FUN_180158a90` / `158220` / `157a10` / `1524c0` | `FakeDnsStart` / `OnRecvFrom` / `BuildFakeAnswer` / `FakeDnsReverseLookup` | `AdguardCore.dll` | Dual-stack `127.0.0.1`/`[::1]` `ldns` FakeDNS | Ghidra decompile |

### 2. Byte-Level Data Structures, Enums & Wire/IPC Contracts

#### A. `AGSplitPosition` (`0..5`) Exact Offset Math
| Value | Name | Formula | TLS Record Rewrite? | TCP Split Offset |
|---:|---|---|---|---|
| `0` | `AGSP_TCP_FIXED` | `fragmentSize` (if `0 < size < len`) | No | `fragmentSize` |
| `1` | `AGSP_FIXED` | `fragmentSize` | Yes (`record1.len = splitPos - 5`) | `splitPos + 5` |
| `2` | `AGSP_SNI_START` | `sniOffset < 9 ? sniOffset : sniOffset - 9` | Yes | `splitPos + 5` |
| `3` | `AGSP_SNI_END` | `sniOffset + sniLen` | Yes | `splitPos + 5` |
| `4` | `AGSP_SNI_MIDDLE` | `sniOffset + (sniLen >> 1)` | Yes | `splitPos + 5` |
| `5` | `AGSP_SNI_RANDOM` | `sniOffset + (mt19937() % sniLen)` | Yes | `splitPos + 5` |

- **HTTP `IncreaseFirstPacketSize`:** Before `"Host: "` (`0x1805db208`, 6 B), inserts `15 × ("Cookie: ___Shortbread=" [22 B] + 333 random `[A-Za-z0-9-_]` chars + "\r\n" [2 B])` = **`5,355` extra bytes**.
- **HTTP `HttpSpaceJuggling`:** `GET /path HTTP/1.1\r\nHost: example.com` → `GET  /path HTTP/1.1\r\nHost:example.com` (length-preserving).

#### B. All `15` `OPROXY_STATE_*` Values (Verified Directly from `0x1805dfe30`)
`0=OPROXY_STATE_INITIALIZED`, `1=OPROXY_STATE_CONNECTING`, `2=OPROXY_STATE_CONNECTING_AIA_REQUESTED`, `3=OPROXY_STATE_CONNECTING_AIA_RECEIVED`, `4=OPROXY_STATE_CONNECTED`, `5=OPROXY_STATE_HTTP_CONN_REQ_SENT`, `6=OPROXY_STATE_SOCKS4_CONN_REQ_SENT`, `7=OPROXY_STATE_SOCKS5_AUTHMETH_REQ_SENT`, `8=OPROXY_STATE_SOCKS5_AUTHMETH_ACKED`, `9=OPROXY_STATE_SOCKS5_AUTH_REQ_SENT`, `10=OPROXY_STATE_SOCKS5_AUTHED`, `11=OPROXY_STATE_SOCKS5_CONN_REQ_SENT`, `12=OPROXY_STATE_FAILED`, `13=OPROXY_STATE_NEGOTIATED`, `14=OPROXY_STATE_FINISHED`.

- **`AGPSCOutboundProxyMode`:** `0=DIRECT`, `1=HTTP_CONNECT`, `2=HTTPS_CONNECT`, `3=SOCKS4`, `4=SOCKS5`, `5=HTTPS_H2_CONNECT`.
- **`AGCFakeDnsResult`:** `0=SUCCESS`, `1=ALREADY_RUNNING`, `2=BIND`, `3=MAKE_NON_BLOCKING`, `4=SOCKET_INIT`.
- **SOCKS4 Wire Format:** `[0x04, 0x01, port(2 BE), ipv4(4), "adguard\0"(8)]` → 8B reply byte `1 == 0x5a`.
- **SOCKS5 Wire Format:** `[0x05, cmd(0x01|0x03), 0x00, atyp(|0xf0 when ext flag set), addr, port(2 BE)]`; user/pass auth `<= 255` B, subneg `0x01`/`0x00`.

### 3. Control Flow, State Machine & Diagrams

```mermaid
flowchart TD
    A["First Outgoing Packet"] --> B{"TLS ClientHello?"}
    B -- Yes --> C["ResolveSplitPos (AGSP 0..5)"]
    C --> D{"strategy > 0 and splitPos > 5?"}
    D -- Yes --> E["SplitTlsRecord (+5B hdr) -> TCP split at splitPos + 5"]
    D -- No --> F["TCP split at fragmentSize"]
    B -- "Plain HTTP (proto 5)" --> G["IncreaseFirstPacketSize (15x357B) -> SpaceJuggling -> Split"]
    E --> H{"splitDelayMs > 0?"}
    F --> H
    G --> H
    H -- Yes --> I["Send frag 1 now; timer flush frag 2"]
    H -- No --> J["Send frag 1 + frag 2 back-to-back"]
    I --> K["OproxyCreate (modes 0..5; FakeDNS reverse lookup)"]
    J --> K
```

```text
function anti_dpi_transform_first_packet(pkt, proto, cfg):
    if proto == TLS and is_client_hello(pkt):
        pos = resolve_split_pos(pkt, cfg.split_strategy, cfg.fragment_size)
        if cfg.split_strategy > AGSP_TCP_FIXED (0) and pos > 5:
            out = split_tls_record(pkt, rec1_payload_len=(pos - 5))
            return send_split(out, offset=(pos + 5), delay_ms=cfg.split_delay_ms)
        return send_split(pkt, offset=pos, delay_ms=cfg.split_delay_ms)
    if proto == HTTP1:
        if cfg.increase_first_packet_size:
            pad = repeat(15, "Cookie: ___Shortbread=" + rand_b64url(333) + "\r\n")  // 5,355 B
            pkt = insert_before(pkt, "Host: ", pad)
        if cfg.http_space_juggling:
            pkt = replace_once(pkt, "GET ", "GET  ")
            pkt = replace_once(pkt, "Host: ", "Host:")
        if cfg.http_fragment_size > 0 and cfg.http_fragment_size < pkt.len:
            return send_split(pkt, offset=cfg.http_fragment_size, delay_ms=cfg.split_delay_ms)
    return send_raw(pkt)
```

### 4. Edge Cases, Workarounds & Failure Modes

| Condition / Failure | Observed Handling / Fallback | Impact if Omitted |
|---|---|---|
| SOCKS5 UDP relay returns hostname `atyp=0x03` | Rejected with error `8` | Undefined UDP sendto target |
| SOCKS4 given IPv6 destination | Rejected (IPv4 only) | Corrupt 8-byte SOCKS4 header |
| SOCKS5 user/password `> 255` B | Rejected (`0x10` / `0x11`) | Length byte truncation |
| Duplicate reachability probes within `999,999,999` ns | Coalesces onto in-flight connection observer | SYN flood to slow/dead IPs |
| `H2OPROXY` CONNECT header `> 8192` B (`0x2000`) | Returns HTTP `400 Bad Request` | Unbounded header buffering |

### 5. Clean-Room Open-Source Design Spec
- Implement Anti-DPI as an optional first-packet transform (TLS SNI-aware record/TCP splitting + delay timer, length-preserving HTTP space juggling, configurable padding), unified async dialer (`Direct`, `HTTP/HTTPS CONNECT`, `SOCKS4`, `SOCKS5+UDP`, `H2 CONNECT`), dual-stack FakeDNS loopback reverse map, and 1 s coalesced reachability cache.

### 6. Verification Test Vectors & Acceptance Criteria

| Test Vector | Input | Expected Output |
|---|---|---|
| `AGSP_SNI_MIDDLE` split | ClientHello with `sniOffset=120, sniLen=12` | `splitPos=126`, 2 valid TLS records (`121`B payload in rec 1), TCP split `131` |
| `IncreaseFirstPacketSize` | `GET / HTTP/1.1\r\nHost: a.com\r\n\r\n` | Length increases by exactly `5,355` bytes before `"Host: "` |
| `HttpSpaceJuggling` | `GET /p HTTP/1.1\r\nHost: a.com\r\n` | `GET  /p HTTP/1.1\r\nHost:a.com\r\n` (exact same length) |
| Reachability coalescing | 2 concurrent checks to same IP:port within `500 ms` | Only 1 TCP SYN probe sent; both observers notified |

### 7. UI / AI Studio Contract
- **Config Keys:** `antiDpiEnabled: bool`, `clientHelloSplitStrategy: AGSplitPosition`, `clientHelloSplitFragmentSize: uint32`, `httpSplitFragmentSize: uint32`, `splitDelayMs: uint32`, `httpSpaceJuggling: bool`, `increaseFirstPacketSize: bool`, `outboundProxy: { mode, host, port, user, password, trustAnyCertificate, udpThroughSocks5Enabled }`.

### 8. Open Questions, Known Gaps & Hand-Off Notes
- **Verified — SOCKS5 `atyp | 0xf0` Extension Flag (`WriteSocks5Conn` @ `0x180133ac0`):** When `param_7 != 0` (non-null client metadata string), sets `atyp |= 0xf0`, writes `uint8 min(strlen(param_7), 255)` followed by raw `param_7` bytes, then emits the standard destination address (`atyp=1/3/4`) and 2-byte BE port.
- **`UNVERIFIED`:** FakeDNS synthetic IP CIDR range allocated inside `BuildFakeAnswer` (`0x180157a10`). **Track 3 (`3.1`–`3.5`) upgraded to 10/10 spec standard.**

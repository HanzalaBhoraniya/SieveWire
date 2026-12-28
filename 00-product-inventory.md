# AdGuard for Windows (v8.0.5604.0) — Complete Product & Binary Inventory

Generated from direct static inspection of `c:\Program Files\AdGuard` (`Build date: 2026-12-01`).
Component versions from `metadata.json`: `CoreLibs 1.23.5`, `DnsLibs 2.10.1`, `FLM 2.3.9` *(compiled `AdGuardFLM.dll` HTTP UA reports `adguard-flm/2.6.2`)*, `Sciter 10.0.12`, `drivers.bin 8.0.93.0` (`NFSDK 1.7.8.6`, `WFP 1.7.3.0`, `SockFilter 1.0.4.9`).

---

## 1. Process Topology & Managed Assemblies (`.NET Framework 4.5`)

| Binary | Role | Scale / Key Observations |
|---|---|---|
| `AdguardSvc.exe` | Windows Service host (`"Adguard Service"`) | `17` TypeDefs, `92` MethodDefs; `AdguardSvc.AdguardService`, `ProjectInstaller`. Hosts `Adguard.Service.dll`. |
| `Adguard.exe` | Desktop UI host (Tray + Sciter + WPF tools) | `516` TypeDefs, `4,287` MethodDefs; embeds Sciter main window, tray menu/toasts, and WPF windows (`FilteringLogView`, `FilterEditorView`, dialogs, `ICSharpCode.AvalonEdit`). |
| `Adguard.BrowserExtensionHost.exe` | Native Messaging Host (`com.adguard.browser_extension_host.nm`) | `48` TypeDefs, `558` MethodDefs; connects browser extensions (Edge/Chrome/Firefox) to the service via WCF IPC (`CommandType 0..13` + `StartApp` handler). |
| `Adguard.Tools.exe` | Privileged CLI maintenance helper | `6` TypeDefs, `72` MethodDefs; handles `/drv_cleanup_reboot`, `/clean_runouce`, `/runService`, `/uninstall`, `/stopService`, `/removeCert`, `/cert_old_uninstall`, `/register`, `/unregister`. |
| `AdGuard.Launcher.exe` / `AdGuard.Launcher.Arm64.exe` | App launcher & window handle forwarder (`COPYDATASTRUCT`) | `14` TypeDefs, `66` MethodDefs. |
| `Adguard.Service.dll` | Core service orchestrator, DI & RPC server | `782` TypeDefs, `7,232` MethodDefs; `TinyIoC`, `TinyMessenger`, `ApplicationApiServer` (`170+` RPC methods), `NetworkFilteringService`, `FilterManagerService`, `FilteringLogService`, `StatisticsService`, `WindowsTrackingBlockingService`, etc. |
| `Adguard.Ipc.dll` | WCF Named Pipe IPC layer | `net.pipe://127.0.0.1/AdguardApiEndpoint`, `IApplicationApi`, `IHostApplicationApi`, `IUiApplicationApi`, `ICommunicationApi`, `NetDataContractFormat`. |
| `Adguard.Core.dll` | Managed P/Invoke & struct wrapper for CoreLibs | `238` TypeDefs, `1,512` MethodDefs, `92` P/Invokes (`91` to `AdguardCore`, `3` to `AdguardCoreTools`, `1` to `kernel32`). |
| `Adguard.CoreApi.dll` | Managed orchestration over `Core` + Drivers + Certs | `61` TypeDefs, `641` MethodDefs; `CoreApi`, `DriverManagementService`, `AdGuardDriverInstaller`, `NfRulesApi`, `CertificateInstaller`. |
| `Adguard.Dns.dll` | Managed P/Invoke & config wrapper for DnsLibs | `306` TypeDefs, `2,618` MethodDefs, `36` P/Invokes. |
| `Adguard.DnsApi.dll` | Managed DNS proxy lifecycle orchestrator | `23` TypeDefs, `171` MethodDefs; `DnsApi.StartDnsFiltering` / `StopDnsFiltering`. |
| `AdGuard.FilterListManager.dll` | Managed Protobuf-over-FFI wrapper for `AdGuardFLM.dll` | `36` Protobuf RPC operations over `flm_call_protobuf`. |
| `Adguard.Commons.dll` | Shared constants, enums, URLs, paths, mappers, backend DTOs | `171` TypeDefs, `2,028` MethodDefs. |
| `Adguard.Core.Common.dll` | Shared CoreLibs logging & exception helpers | `22` TypeDefs, `84` MethodDefs. |
| `Adguard.Network.dll` | Shared `TinyMessenger` network/filtering/DNS/TLS messages | `23` TypeDefs, `103` MethodDefs. |
| `Adguard.Service.Models.dll` | Service settings, tracker/company, DNS & API DTOs | `401` TypeDefs, `5,941` MethodDefs. |
| `Adguard.Service.Mappers.dll` | Object mappers between Service and Core/Dns models | `18` TypeDefs, `65` MethodDefs. |
| `Adguard.UI.dll` | `AdGuard.Sciter` services (`116`) & model mapping (`41` mappers) | `647` TypeDefs, `6,867` MethodDefs. |
| `Adguard.UI.Models.dll` | Sciter bridge DTOs, `RouteName` (`73` routes), `WizardRouteName` (`8` steps) | `806` TypeDefs, `9,809` MethodDefs. |
| `Adguard.UI.Mappers.dll` | UI-to-Service/Sciter mappers | `19` TypeDefs, `910` MethodDefs. |
| `AdGuard.Sciter.Adblocker.dll` | Embedded Sciter web frontend (`PackedResource.bin`, `9.19 MB`) | `3` TypeDefs; UI HTML/CSS/JS/SVG bundle. |
| `AdGuard.Sciter.BaseApi.dll` | Managed Sciter Engine interop, hotkeys, serializer, host API | `867` TypeDefs, `5,244` MethodDefs. |
| `AdGuard.Updater.dll` | Self-updater & WPF update/release-notes UI (`v2.1.133.0`) | `350` TypeDefs, `2,762` MethodDefs; multi-module/merged utilities. |
| `AdGuard.CrashReporter.dll` | Crash & bug-report WPF window + upload client (`v2.1.86.0`) | `356` TypeDefs, `2,824` MethodDefs *(out of scope for OSS core, UI flow noted in Track 7)*. |
| `AdGuard.Utils.Base.dll`, `AdGuard.Utils.dll`, `AdGuard.Utils.UI.dll`, `AdGuard.Utils.UI.PlatformDependent.dll` | Shared Windows helpers: RegistryMonitor, Win32/WtsSession, ProcessRunner, RestClient, ORM, Zip, Toast/Tray | Supporting infrastructure used across Service and UI. |

---

## 2. Native Engines & Libraries (`x64\`, `x86\`, `Arm64\`, `libs\`)

| Binary | Language / Stack | Observed Internals & Export Surface |
|---|---|---|
| `AdguardCore.dll` (`10.25 MB`) | C++ (`core-libs`) | `99` exports (`adg_corelibs_*`, `adg_proxy_*`, `nf_initAG`, `AGNFHandler*`, `AGCApi*`, `AGFP*`, `AGProxyUtils_*`, `uscr_*`, `adg_safebrowsing_*`, `adg_crlitedb_*`). Embedded engines: **BoringSSL** (incl. Post-Quantum `X25519MLKEM768` / `MLKEM1024`), **`ngtcp2` / `nghttp3`** (HTTP/3 & QUIC), **`ProtocolFilters` (`nfapi`)**, **`pcre2`**, **`pugixml`** (`$xmlprune`), **`nlohmann::json`** (`$jsonprune`), **`ffjson`**, **`zlib`**, **`Brotli`**, **`Zstd`**, **`ocsp`**, **`ldns`**, **SQLite** (`gm_values`, `evhosts`), and bundled JS runtimes (**ExtendedCSS**, **Scriptlets**, **ParentalControl/SafeBrowsing/CertError** block pages). |
| `AdguardDns.dll` (`5.06 MB`) | C++ (`dns-libs`, C++20 coroutines) | `66` exports (`ag_dnsproxy_*`, `ag_test_upstream`, `ag_is_valid_dns_rule`, `ag_dns_stamp_*`, `ag_dns_wfpfirewall_*`, `ag_dns_*_if_nameserver`, `ag_dns_filtering_log_action_*`, plus `29` `llhttp_*` exports). Embedded engines: **`libuv`**, **`ldns`**, **`llhttp`**, **`OpenSSL`/`BoringSSL`**, **`nghttp2`**, **`ngtcp2`/`nghttp3`**, **`curl`**, **Win32 `fwpuclnt.dll`** (`Fwpm*`). |
| `AdGuardFLM.dll` (`4.64 MB`) | Rust (`filter-list-manager`, `rusqlite 0.30.0`) | `7` exports (`flm_init_protobuf`, `flm_call_protobuf`, `flm_free_handle`, `flm_free_response`, `flm_default_configuration_protobuf`, `flm_generate_random_key_protobuf`, `flm_get_constants`). Handles SQLite storage/migrations, diff patches (`rcs_diff`), filter preprocessor (`!#if`/`!#include`), rule compilation & integrity signing. |
| `AdguardCoreTools.dll` (`1.47 MB`) | C++ | `5` exports (`adg_proxy_cert_install`, `adg_proxy_cert_is_installed`, `adg_proxy_cert_remove`, `AGExceptionUtils_*`). |
| `AGIpHelperClose.dll` (`135 KB`) | C/C++ | `3` exports (`CloseSocketsByPid`, `GetProcessNameW`, `SetTcpEntry6`). Terminates pre-existing TCP/TCPv6 sockets when filtering attaches. |
| `libs\inststlib64.dll` (`143 KB`) | C/C++ | `8` exports (`InstallLsp`, `InstallLspCat`, `IsInstallLspGUID`, `IsInstallLspNameLib`, `UnInstallLsp*`, `is_install_lsp`). Legacy/optional Winsock LSP management. |
| `sciter.dll` / `sciter-webview.dll` | Native Sciter UI runtime | Renders `AdGuard.Sciter.Adblocker.dll` resources (`SciterBehaviorFactoryInit`). |
| `SQLite.Interop.dll` | Native SQLite for .NET | Backs service/stats SQLite databases (`System.Data.SQLite.dll`). |

---

## 3. Packaged Kernel Drivers (`drivers.bin` -> 26 files across `x64`, `x86`, `arm64`)

1. **WFP Driver Stack (Primary Default):** `adgnetworkwfpdrv.sys` (`\Device\CtrlSM_AG_AdBlocker`, `263` procs) + `AdguardNetLibWfp.dll` (`49` NFSDK exports + `nf_postDataAG`) + `AdguardNetRegWfp.exe`.
2. **SockFilter Driver Stack (Alternative AFD Driver):** `adgnetworksockdrv.sys` (`\Device\CtrlNFSock_AG_AdBlocker`, hooks `\Device\Afd`) + `AdguardNetLibSock.dll` (`46` exports) + `AdguardNetRegSock.exe`.
3. **TDI Driver Stack (Legacy/Frozen, x64/x86):** `adgnetworktdidrv.sys` + `AdguardNetLibTdi.dll` + `AdguardNetRegTdi.exe`.

---

## 4. Pre-Seeded State & Databases (`default.adg`)

- `FLM\agflm_standard.db` (`37.98 MB` SQLite, 12 tables) & `FLM\agflm_dns.db` (`5.04 MB` SQLite, 12 tables)
- `settings.json` (`17.93 MB`, `SchemeVersion: 1370`, `ProtocolVersion: 2`) containing `2,368` `Companies`, `3,330` `Trackers`, `10,336` `PublicSuffixes`, `11` `DnsProviders`, `7` `DnsFeatures`, `150` `ApplicationsLists` entries across `4` lists, `4,289` banking/EV domain exclusions (`DomainsLists["3"]`), `ProtectionSettings`, `NetworkSettings`, `WindowsAdvancedSettings` (`28` knobs), `AnnoyancesSettings`, `DnsSettings`, `StatisticsSettings`, `GeneralSettings`, `WizardSettings`.
- `Userscripts\`: `AdGuard Assistant`, `AdGuard Extra`, `Popup Blocker by AdGuard`, `Web of Trust` (+ Beta variants).

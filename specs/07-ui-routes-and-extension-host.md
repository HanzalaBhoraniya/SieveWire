# Track 7 — Desktop UI, WPF Diagnostics & Browser Companion

> **Binaries:** `Adguard.exe`, `Adguard.UI.dll`, `Adguard.UI.Models.dll`, `Adguard.UI.Mappers.dll`, `AdGuard.Sciter.Adblocker.dll`, `AdGuard.Sciter.BaseApi.dll`, `x64\sciter.dll`, `x64\sciter-webview.dll`, `Adguard.BrowserExtensionHost.exe`, `AdGuard.Utils.UI*.dll`

---

## Micro-Phase `7.1` — Sciter Frontend Architecture, `73` Routes, `8` Wizard Steps & Bridge Services
- **Status:** `[x] Verified` | **Depth:** `Spec Ready`
- **Targets:**
  - `Adguard.UI.dll` (`928,392` B) — SHA-256: `0576A4A1E6A22011D3539BA8085EC7DBEDE57F7EEC48039998EFEB2E333D37DA`
  - `Adguard.UI.Models.dll` (`965,256` B) — SHA-256: `A12A2B4DC618A7E9D92A0DDEB7BD8B6084E7DBAB3C868EAB65B81AF277818DE8`
  - `AdGuard.Sciter.Adblocker.dll` (`9,212,040` B, `v10.0.12.0`) — SHA-256: `43B1AADB981DF959BEC8D8D8FECDAA584E437C0E021168E8FF56A687B036ECFC`
  - `AdGuard.Sciter.BaseApi.dll` (`744,584` B, `v2.1.887`) — SHA-256: `7186E300A2BDD755B7799DBD9A98A335BEEB838422AAF8A1F9921BF113699D4B`
  - `x64\sciter.dll` (`19,252,736` B) — SHA-256: `D4A42B7F28D6CD2A270D38B125754ED91FF505F3824449A0301FEDC51EC3EB9E`
  - `x64\sciter-webview.dll` (`315,904` B) — SHA-256: `1BD34FE9B40065CCE20D6C9B9A32C79310B2F7B199CE868E5B9DAD1330E4BDF0`

### 1. Observed Anchors & Symbol Map

Every managed type/resource referenced by this micro-phase is mapped below. All remaining sections use semantic names.

| Managed Type / Resource | Suggested Semantic Name | Binary | Signature / Purpose | Verification Source |
|---|---|---|---|---|
| `AdGuard.Sciter.Adblocker.PackedResource.bin` | `sciter_frontend_archive` | `AdGuard.Sciter.Adblocker.dll` | `9,194,399`-byte Sciter `SAr\0` archive (`668` table entries = `0x29c`) containing compiled SPA | Resource stream header |
| `AdGuard.Sciter.Adblocker.Metadata` | `sciter_bundle_metadata` | `AdGuard.Sciter.Adblocker.dll` | `SciterVersion = "6.0.3.18"`, `SchemaVersion = "1.139.0"`, `38` `Languages` *(literal typo `FrontendVerison`)* | Reflection |
| `AdGuard.Sciter.SciterServicesProvider` | `sciter_services_registry` | `Adguard.UI.dll` | Exposes `List<...> ApiServices` registered into Sciter script runtime | Reflection |
| `AdGuard.Sciter.SciterCallbacksProvider` | `sciter_callbacks_registry` | `Adguard.UI.dll` | Exposes `List<...> ApiCallbackTypes` for .NET→Sciter push events | Reflection |
| `AdGuard.Sciter.BaseApi.Serializer.ISciterValueSerializer` | `sciter_value_serializer` | `AdGuard.Sciter.BaseApi.dll` | `Deserialize(SciterValue, Type) -> object`, `Serialize(object) -> SciterValue` | Reflection |
| `ProtobufSciterValueSerializer` / `JsonSciterValueSerializer` | `sciter_proto_json_serializers` | `AdGuard.Sciter.BaseApi.dll` | Dual Protobuf / JSON marshaling for `Adguard.UI.Models` DTOs across Sciter boundary | Reflection |
| `AdGuard.Sciter.BaseApi.Host.BaseHostSciterEventHandler` | `sciter_event_handler` | `AdGuard.Sciter.BaseApi.dll` | Dispatches native Sciter window events & script calls into C# services | Reflection |
| `AdGuard.Sciter.BaseApi.Helpers.SciterPumpGate` | `sciter_pump_gate` | `AdGuard.Sciter.BaseApi.dll` | Coordinates UI thread pump shutdown vs pending async callbacks | Reflection |
| `Adguard.UI.Models.RouteName` | `route_name_enum` | `Adguard.UI.Models.dll` | Complete SPA navigation enum (`0..73`, `74` entries incl. `Unknown=0`) | Reflection |
| `Adguard.UI.Models.WizardRouteName` | `wizard_route_enum` | `Adguard.UI.Models.dll` | Onboarding wizard enum (`0..8`, `9` entries incl. `Unknown=0`) | Reflection |

---

### 2. Byte-Level Data Structures, Enums & Wire/IPC Contracts

#### 2.1 `PackedResource.bin` Archive Header (`AdGuard.Sciter.Adblocker.dll`)

| Offset | Size | Type | Value / Field | Meaning |
|---|---:|---|---|---|
| `+0x00` | `4` B | ASCII | `53 41 72 00` (`"SAr\0"`) | Sciter Archive (`packfolder`) magic |
| `+0x04` | `4` B | `uint32_le` | `0x0000029C` (`668`) | Resource directory entry count |
| `+0x08` | var | entries | compressed/indexed tree | Loaded via `SciterAppResource.ArchiveResource` |

- **Supported UI Locales (`38`):** `cs`, `da`, `de`, `en`, `es`, `fr`, `hr`, `id`, `it`, `lt`, `hu`, `nl`, `no`, `pl`, `pt-BR`, `pt-PT`, `ro`, `sk`, `sl`, `sr-Latn`, `fi`, `sv`, `vi`, `tr`, `be`, `bg`, `mk`, `ru`, `uk`, `el`, `hy`, `ar`, `fa`, `he`, `zh-CN`, `zh-TW`, `ja`, `ko`.

#### 2.2 Complete `RouteName` Enum (`0..73`, `Adguard.UI.Models.dll`)

| Group | Exact Values (`id = Name`) |
|---|---|
| Core / Shell | `0 = Unknown`, `1 = Home`, `14 = Stories`, `27 = Updates` |
| Statistics (`2..13`) | `2 = Statistics`, `3 = StatisticsApps`, `4 = StatisticsApp`, `5 = StatisticsExecutables`, `6 = StatisticsExecutable`, `7 = StatisticsCompanies`, `8 = StatisticsCompany`, `9 = StatisticsDomains`, `10 = StatisticsDomain`, `11 = StatisticsSubdomains`, `12 = StatisticsSubdomain`, `13 = StatisticsDnsRequests` |
| Settings (`15..26`, `58..66`, `68..70`, `73`) | `15 = Settings`, `16 = SettingsApp`, `17 = SettingsLicense` *(Out of Scope)*, `18 = SettingsSupport`, `19 = SettingsSupportBugReport`, `20 = SettingsAbout`, `21 = SettingsNetwork`, `22 = SettingsAdvanced`, `23 = SettingsAppFilterProxy`, `24 = SettingsHttpsFiltering`, `25 = SettingsWebsiteAllowlist`, `26 = SettingsWebsiteEvExclusions`, `58 = SettingsAdvancedExcludeAppsFromFiltering`, `59 = SettingsAdvancedExcludeIpRangesFromFiltering`, `60 = SettingsAdvancedTcpKeepaliveForOutgoingSockets`, `61 = SettingsAdvancedFragmentationDelay`, `62 = SettingsAdvancedUseFallbackDnsServers`, `63 = SettingsAdvancedCustomBootstrapAddresses`, `64 = SettingsAdvancedBlockingModeForDnsRules`, `65 = SettingsAdvancedExcludedWifiNetworks`, `66 = SettingsAdvancedFilterSecureDns`, `68 = SettingsImport`, `69 = SettingsNetworkDriver`, `70 = SettingsSupportLogs`, `73 = SettingsFilterEvCertificate` |
| Protection (`28..55`, `67`, `71..72`) | `28 = Protection`, `29 = ProtectionAdBlocking`, `30 = ProtectionLanguageSpecificAdBlocking`, `31 = ProtectionAdBlockingUserRules`, `32 = ProtectionAdBlockingUserRulesAddOrEdit`, `33 = ProtectionAnnoyanceBlocking`, `34 = ProtectionBrowsingSecurity`, `35 = ProtectionParentalControl`, `36 = ProtectionParentalControlAllowlist`, `37 = ProtectionParentalControlBlocklist`, `38 = ProtectionExtensions`, `39 = ProtectionTrackingProtection`, `40 = ProtectionDnsProtection`, `41 = ProtectionDnsServer`, `42 = ProtectionDnsFilters`, `43 = ProtectionDnsUserRules`, `44 = ProtectionDnsUserRulesAddOrEdit`, `45 = ProtectionDnsAllowlist`, `46 = ProtectionDnsBlocklist`, `47 = ProtectionTrackingProtectionCustomSettings`, `48 = ProtectionSelfDestructionFirstPartyCookies`, `49 = ProtectionSelfDestructionThirdPartyCookies`, `50 = ProtectionHideRefererFromThirdParties`, `51 = ProtectionHideYourUserAgent`, `52 = ProtectionMaskYourIpAddress`, `53 = ProtectionProtectAgainstDpi`, `54 = ProtectionDnsServerDetails`, `55 = ProtectionEditDnsServer`, `67 = ProtectionVpn`, `71 = ProtectionProtectAgainstDpiClientHelloSplit`, `72 = ProtectionProtectAgainstDpiHttpSplit` |
| Apps (`56..57`) | `56 = AppsManagement`, `57 = AppsManagementSeparateApp` |

#### 2.3 Complete `WizardRouteName` Enum (`0..8`)

`0 = Unknown`, `1 = Home`, `2 = BlockAds`, `3 = BlockAnnoyances`, `4 = BlockPhishingAndMalware`, `5 = BlockTrackers`, `6 = EnableHttpsFiltering`, `7 = AdguardMobile`, `8 = Finish`.

#### 2.4 Core Envelope DTOs (`Adguard.UI.Models.*`, Protobuf)

| DTO | Fields |
|---|---|
| `OperationResult` | `ErrorCode`, `ErrorDescription (string)`, `HasErrorDescription (bool)` |
| `RouteItem` | `Tab (RouteName)` |
| `TrackingSettingsLevelValue` | `Level (TrackingSettingsLevel)` |
| `UserRulesViewStateChangedType` | `Type (UserRulesType)` |
| `ApplicationReadyResult` | `Status (ApplicationReadyStatus)` |

#### 2.5 All `52` In-Scope `AdGuard.Sciter.I*Service` Bridge Contracts (`179` Exact Methods)

*(Excluded Out-of-Scope interfaces: `ILicenseService`, `ILicenseCallbackService`, `IAuthenticationService`, `ITelemetryService`.)*

| Domain | Interface (Method Count) | Exact Methods (`Return Name(Arg)`) |
|---|---|---|
| **Shell / Router / Startup** | `IInternalService` (`9`) | `OperationResult ExportLogs(StringValue)`, `ExportSettings(StringValue)`, `EntireSettings GetEntireSettings(EmptyValue)`, `EmptyValue HandleException(Exception)`, `EntireSettingsOperationResult ImportSettings(StringValue)`, `ImportSettingsFromUrl(StringValue)`, `EmptyValue Initialize(EmptyValue)`, `OnCloseWindow(EmptyValue)`, `EntireSettingsOperationResult ResetSettingsToDefaults(EmptyValue)` |
| 〃 | `IRouterCallbackService` (`1`) | `EmptyValue OnTabChanged(RouteItem)` |
| 〃 | `IApplicationStartupCallbackService` (`2`) | `EmptyValue OnApplicationReady(ApplicationReadyResult)`, `OnApplicationUpgradeStarted(EmptyValue)` |
| 〃 | `IActionInvokedCallbackService` (`3`) | `EmptyValue OnExportLogsInvoked(EmptyValue)`, `OnResetSettingsToDefaultCompleted(EmptyValue)`, `OnResetSettingsToDefaultInvoked(EmptyValue)` |
| 〃 | `ICustomProtocolCallbackService` (`5`) | `OnDnsDetected(DnsServerDetectedResult)`, `OnDnsStampDetected(StringValue)`, `OnExtensionDetected(ExtensionMeta)`, `OnFilterSubscriptionDetected(Filter)`, `OnLicenseDetected(StringValue)` *(OOS)* |
| **Protection / Updates** | `IProtectionService` (`3`) / `IProtectionStateCallbackService` (`1`) | `OperationResult RepairProtection/StartProtection/StopProtection(EmptyValue)` / `OnProtectionStateUpdated(ProtectionStateResult)` |
| 〃 | `IAppInfoService` (`3`) / `IAppInfoCallbackService` (`1`) | `AppInfo CheckForAplicationUpdates/GetAppInfo(EmptyValue)`, `StartApplicationUpdate(EmptyValue)` / `OnAppInfoUpdated(EmptyValue)` |
| 〃 | `IUpdateService` (`3`) / `IUpdateCallbackService` (`1`) | `ApplicationUpdateResult CheckForApplicationUpdates(EmptyValue)`, `EntitiesUpdateResult CheckForEntityUpdates(EntityUpdateRequest)`, `UpdateApplication(ApplicationUpdateResult)` / `OnApplicationUpdateAvailable(ApplicationUpdateResult)` |
| **Ad Blocking & Filters** | `IAdblockingSettingsService` (`4`) / `Callback` (`1`) | `GetAdblockingSettings`, `SetAdblockingSettings`, `OpenFilterEditor`, `OpenFilterEditorByFilterId(StringValue)` / `OnAdblockingSettingsUpdated` |
| 〃 | `IAdblockingFilterService` (`2`) | `ExportUserRules(StringValue)`, `FilterRulesOperationResult ImportUserRules(StringValue)` |
| 〃 | `IRegionalFiltersSettingsService` (`4`) / `Callback` (`1`) | `Get/SetRegionalFiltersSettings`, `Enable/DisableRegionalFilterByLanguageCode(StringValue)` / `OnRegionalFiltersSettingsUpdated` |
| 〃 | `IFilterService` (`6`) | `AddOrEditFilter(Filter)`, `AddOrEditFilterRules(FilterRules)`, `FiltersList CheckForFilterUpdates(EmptyValue)`, `ClearFilter(FilterInfo)`, `DeleteFilter(FilterInfo)`, `DeleteFilterRules(FilterRulesInfo)` |
| 〃 | `IUserRuleService` (`8`) / `Callback` (`2`) | `AddOrEditUserRule`, `DeleteAllUserRules`, `DeleteUserRule`, `ExportUserRules`, `GetUserRules`, `GetUserRulesViewState`, `ImportUserRules`, `SaveUserRules` / `OnPlatformRuleEditorStateChanged(BoolValue)`, `OnUserRuleViewStateChanged(UserRulesViewStateChangedType)` |
| **Annoyances / Security / Parental** | `IAnnoyancesBlockingSettingsService` (`3`) / `Callback` (`2`) | `Get/SetAnnoyancesBlockingSettings`, `SetForcedFiltersConsent` / `OnAnnoyancesBlockingSettingsUpdated`, `OnForceShowFiltersConsentDialog(AnnoyancesFilters)` |
| 〃 | `IBrowsingSecuritySettingsService` (`2`) / `Callback` (`1`) | `Get/SetBrowserSecuritySettings` / `OnBrowsingSecuritySettingsUpdated` |
| 〃 | `IParentalControlSettingsService` (`14`) / `Callback` (`4`) | `Get/SetParentalControlSettings`, `AddOrEdit/Delete/Clear/Export/ImportDomain{Allow,Block}list`, `ContinueWithAccessChecked(BoolValue)`, `ContinueWithPasswordDialogClosed` / `OnDomains{Allow,Block}listUpdated`, `OnParentalControlAccessCheck`, `OnParentalControlSettingsUpdated` |
| **Tracking / Anti-DPI** | `ITrackingProtectionSettingsService` (`5`) / `Callback` (`1`) | `Get/SetCustomTrackingProtectionSettings`, `Get/SetGeneralTrackingProtectionSettings`, `ResetCustomTrackingProtectionSettingsToLevel(TrackingSettingsLevelValue)` / `OnCustomTrackingProtectionSettingsUpdated` |
| **DNS Protection** | `IDnsProtectionSettingsService` (`8`) / `Callback` (`3`) | `AddOrEditDnsServer`, `CanAddOrEditDnsServer`, `DeleteDnsServer`, `Get/SetDnsProtectionSettings`, `GetDnsProviders`, `OpenFilterEditor`, `SelectDnsServer` / `OnDnsProtectionSettingsUpdated`, `OnDnsProvidersUpdated`, `OnSelectedDnsServerUpdated` |
| **Extensions / Userscripts** | `IExtensionsSettingsService` (`11`) / `Callback` (`2`) | `AddOrEditExtension`, `DeleteExtension`, `GetExtensionContent`, `GetExtensionsAffectedByResettingToDefault`, `Get/SetExtensionsSettings`, `OpenGmStorage`, `ParseExtensionMeta`, `ReinstallExtension`, `ResetToDefaults`, `UpdateExtensions` / `OnExtensionsSettingsUpdated`, `OnExtensionsUpdated` |
| **Network / HTTPS / Advanced** | `INetworkSettingsService` (`3`) / `Callback` (`1`) | `Get/SetNetworkSettings`, `ReinstallCertificate` / `OnNetworkSettingsUpdated` |
| 〃 | `IHttpsFilteringService` (`13`) | `Add/Delete/Export/Import/Get*ViewState/Is*Exists` for both `HttpsExclusions` & `EvExclusions`, plus `ComplementExclusions(Domains)` |
| 〃 | `IAdvancedSettingsService` (`3`) / `Callback` (`1`) | `Get/SetAdvancedSettings`, `ResetToDefaults` / `OnAdvancedSettingsUpdated` |
| **Apps & Statistics** | `IAppsManagementService` (`9`) / `Callback` (`1`) | `Add/RemoveApplication`, `GetApplications`, `ResetAllToDefaults`, `ResetAppToDefaults`, `SetFilterAllStatus`, `SetFilteringStatus`, `SetFilterUnknownApps`, `SetRouteAllStatus` / `OnAppsManagementUpdated` |
| 〃 | `IStatisticsService` (`7`) | `ClearStatistics`, `GetCompanyStatistics`, `GetDnsStatistics`, `GetGeneralStatistics`, `GetMultiApplicationStatistics`, `Get/SetStatisticsSettings` |
| **Logs / Support / Misc** | `IFilteringLogService` (`3`) | `OpenFilteringLog`, `ExportLogs`, `ImportLogs` |
| 〃 | `IApplicationSettingsService` (`2`) / `Callback` (`2`) | `Get/SetApplicationSettings` / `OnApplicationSettingsUpdated`, `OnImportSettingsUrlClicked` |
| 〃 | `IBrowserAssistantSettingsService` (`3`) / `Callback` (`1`) | `GetBrowserAssistantSettings`, `InstallBrowserAssistant`, `SetLegacyAssistantStatus` / `OnBrowserAssistantSettingsUpdated` |
| 〃 | `IAdguardVpnSettingsService` (`3`) / `Callback` (`2`) | `Get/SetAdguardVpnSettings`, `RunVpnApp` / `OnAdguardVpnSettingsUpdated`, `OnVerboseLogLevelConfirmationDialogRequired` |
| 〃 | `IWizardService` (`2`), `ISupportService` (`2`), `INotifyShownService` (`2`) / `Callback` (`1`), `IRateUsService` (`1`) / `Callback` (`1`) | `Get/SetWizardSettings`, `ContactToSupport`/`GetReportSiteUrl`, `Get/SetNotifyShown`, `SetUserRateUsDialogResult` |

---

### 3. Control Flow, State Machine & Diagrams

```mermaid
flowchart LR
    SPA["Sciter SPA (PackedResource.bin SAr\\0, 668 entries, 38 locales)"]
    SPA -- "JS/TIS call" --> HANDLER["BaseHostSciterEventHandler (AdGuard.Sciter.BaseApi)"]
    HANDLER --> SER["ProtobufSciterValueSerializer / JsonSciterValueSerializer"]
    SER --> SVC["SciterServicesProvider (52 in-scope AdGuard.Sciter.* services)"]
    SVC --> CLIENT["Adguard.UI.Service.IClient*Service (WCF IPC -> AdguardSvc)"]
    CLIENT -- "Service*Message push" --> CB["SciterCallbacksProvider (*CallbackService)"]
    CB --> SER2["Serialize(Protobuf DTO -> SciterValue)"]
    SER2 -- "async callback (guarded by SciterPumpGate)" --> SPA
```

#### 3.1 Key Algorithms (Language-Agnostic Pseudocode)

```text
function invoke_sciter_service(service_name, method_name, sciter_args):
    svc = services_provider.resolve(service_name)
    method = svc.find_method(method_name)
    req_dto = serializer.deserialize(sciter_args[0], method.param_type)
    resp_dto = method.invoke(svc, req_dto)      // forwards via IClient*Service WCF IPC
    return serializer.serialize(resp_dto)

function push_callback(callback_name, event_dto):
    if pump_gate.is_shutting_down(): return
    val = serializer.serialize(event_dto)
    sciter_host.call_js(callback_name, val)
```

#### 3.2 Thread Safety, Locking & Lifetime
- `SciterPumpGate` coordinates window teardown against in-flight async callbacks, throwing `SciterEngineDestroyedException` rather than calling into a destroyed native `sciter.dll` window handle.
- All Sciter bridge calls return typed `OperationResult` (`ErrorCode`, `ErrorDescription`) envelopes instead of throwing raw exceptions into JavaScript.

---

### 4. Edge Cases, Workarounds & Failure Modes

| Condition / Failure | Observed Handling / Fallback | Impact if Omitted |
|---|---|---|
| Backend push event arrives while main window closing | `SciterPumpGate` blocks dispatch / throws `SciterEngineDestroyedException` | Native crash in `sciter.dll` |
| Unsupported UI locale configured | Falls back within the `38` bundled locales in `AdGuard.Sciter.Adblocker.Metadata.Languages` | Blank/missing translations |
| Heavy rule editor or Filtering Log opened | Delegates to native WPF windows (`OpenFilterEditor`, `OpenFilteringLog`) — see **`7.2`** | Sluggish Sciter rendering on 350k+ lines |
| Malformed custom protocol URI (`adguard:`/`sdns:`) | Routed to `ICustomProtocolCallbackService` with structured detection result | Unhandled crash or silent drop |
| Annoyances filter toggled for first time | Fires `OnForceShowFiltersConsentDialog(AnnoyancesFilters)` before enabling | Enables intrusive annoyance rules without user consent |

---

### 5. Clean-Room Open-Source Design Spec

- **Module Boundaries (Google AI Studio Build App → Backend API):**
  1. `ui_router`: flat route table matching all `73` logical screens (grouping Home, Statistics `12`, Protection `31`, Apps `2`, Settings `24`, Wizard `8`, minus Out-of-Scope License/Promo views).
  2. `ui_bridge`: typed JSON-over-IPC (or Tauri `invoke` + event emit) implementing the `52` domain services (`Get*`, `Set*`, `On*Updated`) using a unified `{ errorCode, errorDescription }` `OperationResult` envelope.
  3. `i18n_bundle`: external JSON locale packs supporting RTL (`ar`, `fa`, `he`) and `38+` languages.
- **Intentional Redesigns:** Build the UI in modern React/TypeScript (designed via Google AI Studio Build App) hosted in WebView2/Tauri instead of proprietary Sciter `6.0.3.18`, keeping the exact same clean `Get*`/`Set*`/`On*Updated` domain-service contract.

---

### 6. Verification Test Vectors & Acceptance Criteria

| # | Input | Expected Output |
|---:|---|---|
| 1 | Read first 8 bytes of `PackedResource.bin` | `53 41 72 00 9c 02 00 00` (`"SAr\0"`, `668` entries) |
| 2 | Enumerate `RouteName` | `0..73` (`74` entries incl. `Unknown=0`) |
| 3 | Enumerate `WizardRouteName` | `0..8` (`9` entries incl. `Unknown=0`) |
| 4 | Count in-scope `AdGuard.Sciter.I*Service` interfaces | `52` interfaces, `179` methods |
| 5 | Call `IAnnoyancesBlockingSettingsService.SetAnnoyancesBlockingSettings` first time | Triggers `OnForceShowFiltersConsentDialog` |
| 6 | Trigger push callback after window close | Blocked cleanly by `SciterPumpGate` (no crash) |

**Checklist:**
- [ ] All `73` routes + `8` wizard steps mapped for Google AI Studio UI generation.
- [ ] All `52` in-scope Sciter service interfaces (`179` methods) mapped 1:1.
- [ ] Unified `OperationResult` error envelope and safe window-teardown callback gating.
- [ ] `38` locales (incl. RTL) supported.

---

### 7. UI / AI Studio Contract

Every screen in the Google AI Studio design maps directly to the `RouteName` (`1..73`), `WizardRouteName` (`1..8`), and `52` `AdGuard.Sciter.I*Service` interfaces in Section 2 above — use `Get*` on screen mount, `Set*` on toggle/save, and subscribe to `On*Updated` push events for live cross-window sync with tray/WPF/service changes.

---

### 8. Open Questions, Known Gaps & Hand-Off Notes

- **`UNVERIFIED` — Internal HTML/JS/CSS source files inside `PackedResource.bin` (`SAr\0`):** Header (`"SAr\0"`, `668` entries) verified; archive was not unpacked/decompiled (proprietary frontend assets are NOT needed for our clean-room React/AI Studio UI redesign).
- **`UNVERIFIED` — Complete inner Protobuf field lists for all `~90` individual `Adguard.UI.Models.*` request/response DTOs:** Envelope DTOs (`OperationResult`, `RouteItem`, `TrackingSettingsLevelValue`, `UserRulesViewStateChangedType`, `ApplicationReadyResult`) and all `179` method signatures are verified; individual settings DTO fields mirror `settings.json` documented in `6.3`.
- **Cross-Phase References:** WPF Filtering Log, Rule Generator & AvalonEdit Rule/Filter Editors → **`7.2`**; Browser Companion Native Messaging & Tray/Toasts → **`7.3`**.

---

## Micro-Phase `7.2` — WPF Filtering Log, Rule Generator & AvalonEdit Rule/Filter Editors
- **Status:** `[x] Verified` | **Depth:** `Spec Ready`
- **Targets:**
  - `Adguard.exe` (`3,021,448` B) — SHA-256: `11EA08EB2C58D5BAF9ABCAE2A2AD4B53289E64545688093B7D3054C6EC8EFEE3`
  - `Adguard.Service.dll` (`911,496` B) — SHA-256: `8AF2904C6AAD7723E2CBFCCB402126CE756A44D9DE78E03C1191CC4B08883342`
  - `Adguard.Commons.dll` (`334,984` B) — SHA-256: `D3CC36E959483485FAE871987AD2AE4D3F1D3786C89D9C5983A9432FAB2A6546`
  - `Adguard.Core.dll` (`179,336` B) — SHA-256: `960158CE18DEE30FA6EDA4621F3B607E7E8644D55DA1493531E6305AD94CCD3F`
  - `Adguard.UI.dll` (`928,392` B) — SHA-256: `0576A4A1E6A22011D3539BA8085EC7DBEDE57F7EEC48039998EFEB2E333D37DA`
  - `ICSharpCode.AvalonEdit.dll` (`631,512` B) — SHA-256: `7581B7FCF422FA52992150032956618524C3B68BA480C408F28DAEE6A87AF6EE`

### 1. Observed Anchors & Symbol Map

Every managed type, view, service facade, and resource referenced by this micro-phase is mapped below. All remaining sections use semantic names.

| Managed Type / Resource | Suggested Semantic Name | Binary | Signature / Purpose | Verification Source |
|---|---|---|---|---|
| `Adguard.View.FilteringLog.FilteringLogView` | `wpf_filtering_log_view` | `Adguard.exe` | Main native WPF Filtering Log window (`view/filteringlog/filteringlogview.baml`) | Reflection + BAML resource |
| `Adguard.View.FilteringLog.FilteringLogDetailsView` | `wpf_log_details_shell` | `Adguard.exe` | Tabbed detail pane hosting `General` (`0`), `Network` (`1`), `Preview` (`2`), `Html` (`3`) views | Reflection + BAML resource |
| `General/Network/Preview/HtmlFilteringLogDetailsView` | `wpf_log_detail_tabs` | `Adguard.exe` | 4 per-tab detail subviews + matching `*FilteringLogDetailsViewModel` classes | Reflection + BAML resource |
| `Adguard.View.FilteringLog.EventHandlers.TextBoxFocusEventWrapper` | `textbox_focus_wrapper` | `Adguard.exe` | Focus/selection helper for search & copyable fields in Filtering Log | Reflection |
| `Adguard.ViewModel.FilteringLog.FilteringLogViewModel` | `filtering_log_vm` | `Adguard.exe` | Ring cap (`10000`), autocomplete (`1000`), throttles (`500 ms` / `1 s`), party & status filters | Reflection |
| `Adguard.ViewModel.FilteringLog.PreviewFilteringLogDetailsViewModel` | `preview_details_vm` | `Adguard.exe` | Body preview cap (`3 MiB`), `1024`-char wrap with `U+2064` + sentinel comment, `1×1` px image gate | Reflection |
| `Adguard.UI.Model.LogRecordUI` | `log_record_ui_dto` | `Adguard.UI.dll` | Full UI view-model DTO with **`101`** public instance properties (network, TLS/ECH, DNS, rules, headers) | Reflection |
| `Adguard.UI.Services.ClientUserPreferencesFilteringLogService` | `log_prefs_client` | `Adguard.exe` | Persists Filtering Log column/filter preferences client-side | Reflection |
| `Adguard.Service.FilteringLog.FilteringLogService` | `filtering_log_service` | `Adguard.Service.dll` | Backend event cache (`10000`), sets `AGDeveloperModeFlags = 14`, post-apply rule evaluator | Reflection |
| `Adguard.Service.FilteringLog.RuleGenerationFacade` | `http_rule_gen_facade` | `Adguard.Service.dll` | `GetGeneratedRuleTemplates(ulong, Guid)` & `GetGeneratedRule(string, RuleGenerationOptions)` | Reflection |
| `Adguard.Service.FilteringLog.DnsRuleGenerationFacade` | `dns_rule_gen_facade` | `Adguard.Service.dll` | DNS rule generator mapping `AGRGO_IMPORTANT` → `Important` and `AGRGO_DNSTYPE` → `DnsType` | Reflection |
| `Adguard.Core.Api.FilteringLogAction.FilteringLogRuleGenerator` | `core_rule_generator` | `Adguard.Core.dll` | Overloaded `GetFilteringLogAction()` (+ cookie, HTML element, raw rule) & `GenerateRuleFromTemplate` | Reflection |
| `Adguard.View.FilterEditor.{AdBlocker,Dns,}FilterEditorView` | `wpf_filter_editor_views` | `Adguard.exe` | Native WPF filter & user-rule editor views backed by `AdblockerFilterEditorViewModel`, `DnsFilterEditorViewModel`, `FilterEditorViewModel` | Reflection |
| `Adguard.ViewModel.FilterEditor.FilterEditorViewModel` | `filter_editor_vm` | `Adguard.exe` | Batch loader (`2000` / `10 ms`), retry loop (`3` × `10 ms`), `status:enabled`/`status:disabled` filter tokens, undo limit `Int32.MaxValue` | Reflection |
| `Adguard.ViewModel.FilterEditor.InactiveReason` | `inactive_reason_model` | `Adguard.exe` | `{ LinkText, Route }` warning banner explaining why a filter/rule is inactive | Reflection |
| `Adguard.View.Dialogs.AddRuleDialogView` (+ `ViewModel`) | `add_rule_dialog` | `Adguard.exe` | Interactive rule builder dialog consuming `GeneratedRuleTemplates` & option checkboxes | Reflection + BAML resource |
| `Adguard.View.Dialogs.ExtensionEditDialog` (+ Code/GM VMs) | `extension_edit_dialog` | `Adguard.exe` | Userscript editor dialog (`ExtensionEditDialogViewModel`, `ExtensionEditCodeDialogViewModel`, `ExtensionEditGmPropertiesDialogViewModel`) | Reflection + BAML resource |
| `Adguard.ViewModel.Dialogs.MvvmTextEditor` | `mvvm_avalon_editor` | `Adguard.exe` | MVVM-bindable wrapper around `ICSharpCode.AvalonEdit.TextEditor` | Reflection |
| `CustomFilterInstallDialog`, `CustomUserFilterInstallDialog`, `CustomUserMessageDialog`, `FilterSubscriptionDetectedDialog`, `FilterSubscriptionsDialog`, `ImportUserConfigurationProgressDialog`, `ProgressDialog`, `NotificationWindow` | `wpf_auxiliary_dialogs` | `Adguard.exe` | Supporting modal dialogs (`ProgressDialog` steps: `SendingStep=0`, `SuccessStep=1`, `FailStep=2`) | Reflection + BAML resource |
| `ICSharpCode.AvalonEdit.Highlighting.Resources.*.xshd` | `avalon_builtin_xshd` | `ICSharpCode.AvalonEdit.dll` | `21` built-in highlighters (`Json`, `JavaScript`, `HTML`, `CSS`, `XML`, etc.) + `2` `.xsd` schemas; **no** custom AdGuard filter `.xshd` embedded | Manifest resource scan |

---

### 2. Byte-Level Data Structures, Enums & Wire/IPC Contracts

#### 2.1 Core Filtering Log Enums

**`LogRecordType` (`Adguard.Commons.Model.FilteringLog.LogRecordType`, `0..5`):**

| Value | Name | Meaning |
|---:|---|---|
| `0` | `Blocked` | Request/query blocked (maps from `AGRequestStatus.RS_BLOCKED = 8`) |
| `1` | `Whitelisted` | Allowed by exception rule / allowlist (maps from `AGRequestStatus.RS_ALLOWED = 4`) |
| `2` | `Processed` | Response body/element modified (`$replace`, cosmetic, HTML, scriptlet, etc.) |
| `3` | `ProcessedMeta` | Headers/cookies/URL/referrer/CSP/permissions modified without body rewrite |
| `4` | `Failed` | Transport or processing error (`RS_FAILED = 16`) |
| `5` | `Bypassed` | Skipped by exclusion / not filtered |

**`LogRecordBlockType` (`Adguard.Commons.Model.FilteringLog.LogRecordBlockType`, `0..17`):**

| Value | Name | Value | Name | Value | Name |
|---:|---|---:|---|---:|---|
| `0` | `UrlFilter` | `6` | `HtmlElement` | `12` | `Hls` |
| `1` | `ParentalControl` | `7` | `Csp` | `13` | `RemoveParam` |
| `2` | `Safebrowsing` | `8` | `Cookie` | `14` | `ReferrerPolicy` |
| `3` | `StealthMode` | `9` | `Header` | `15` | `Extension` |
| `4` | `Cosmetic` | `10` | `Permissions` | `16` | `UrlTransform` |
| `5` | `Replace` | `11` | `JsonPrune` | `17` | `XmlPrune` |

**`ContentTypeUI` Bitmask (`Adguard.UI.Model.ContentTypeUI`, `0..2047`):**

| Bit / Value | Name | Bit / Value | Name |
|---:|---|---:|---|
| `0` | `None` | `64` | `Media` |
| `1` | `Other` | `128` | `Connection` |
| `2` | `HTML` | `256` | `HttpsTunnel` |
| `4` | `CSS` | `512` | `Cookie` |
| `8` | `Javascript` | `1024` | `DNS` |
| `16` | `Ajax` | `513` | `OTHER` (`Other \| Cookie`, constant in `filtering_log_vm`) |
| `32` | `Image` | `2047` | `Any` (all 11 content bits set) |

**Rule Generation & Core Status Enums:**

| Enum | Exact Values |
|---|---|
| `FilteringLogActionCode` (`Adguard.Commons`) | `Block = 0`, `Unblock = 1` |
| `RuleGenerationOptions` (`Adguard.Commons`, flags) | `AllDomains = 1`, `Important = 2`, `Thirdparty = 4`, `Appname = 8`, `Removeparam = 16`, `DnsType = 32` |
| `AGRuleGenerationOptions` (`Adguard.Core`, flags) | `RGO_ALL_DOMAINS = 1`, `RGO_IMPORTANT = 2`, `RGO_THIRDPARTY = 4`, `RGO_APPNAME = 8`, `RGO_REMOVEPARAM = 16` |
| `AGRequestStatus` (`Adguard.Core`, flags) | `RS_NONE = 0`, `RS_MODIFIED_META = 1`, `RS_MODIFIED_CONTENT = 2`, `RS_ALLOWED = 4`, `RS_BLOCKED = 8`, `RS_FAILED = 16` |
| `AGDeveloperModeFlags` (`Adguard.Core`, flags) | `DMF_NONE = 0`, `DMF_PAGE_DEBUG_COMMENTS = 1`, `DMF_SCRIPTLETS_DEBUG = 2`, `DMF_HTML_ELEMENT_IN_REMOVED_EVENT = 4`, `DMF_CONTENTSCRIPT_DEBUG = 8`, `DMF_CALLBACKS_PROFILING = 16` — **`filtering_log_service` sets `14` (`2 \| 4 \| 8`)** |
| `PreviewType` (`Adguard.ViewModel.FilteringLog`) | `None = 0`, `Image = 1`, `Text = 2` |
| `ProgressSteps` (`ProgressDialog`) | `SendingStep = 0`, `SuccessStep = 1`, `FailStep = 2` |

#### 2.2 Complete `LogRecordUI` Schema (`101` Public Instance Properties, `Adguard.UI.Model.LogRecordUI`)

| Group (Count) | Exact Properties (`Name : Type`) |
|---|---|
| **Identity & Timing (`9`)** | `RequestArgId : Guid`, `ConnectionId : UInt64`, `RequestId : UInt64`, `ProcessId : UInt64`, `Time : DateTime`, `StartProcessRequestTime : DateTime`, `StartProcessRequestTimeString : String`, `ProcessRequestElapsedMs : Int32`, `ProcessRequestElapsedString : String` |
| **App & Process (`4`)** | `AppExecutable : String`, `AppPath : String`, `Process : String`, `IsProxyClientPath : Boolean` |
| **Request / Response (`18`)** | `Url : String`, `Name : String`, `Host : String`, `Source : String`, `RedirectUrl : String`, `Method : String`, `ProtocolType : String`, `RemoteIpAddress : String`, `StatusCode : Int32`, `StatusDescription : String`, `StatusString : String`, `RequestSizeBytes : Int32`, `ResponseSizeBytes : Int32`, `Size : String`, `RequestHeaders : Dictionary<String,String>`, `RequestHeadersString : String`, `ResponseHeaders : Dictionary<String,String>`, `ResponseHeadersString : String` |
| **Content & Element Preview (`5`)** | `Type : ContentType`, `TypeUI : ContentTypeUI`, `ContentTypeString : String`, `ElementContentOverview : String`, `ElementContent : String` |
| **TLS / Certificate / ECH (`12`)** | `HasTlsInfo : Boolean`, `TlsVersion : String`, `Cipher : String`, `CertificateIssuer : String`, `EncryptedClientHelloEnabled : Boolean`, `EchStateText : String`, `TooltipCertificateCipherFirst : String`, `TooltipCertificateCipherSecond : String`, `TooltipCertificateClientHello : String`, `TooltipCertificateIssuerFirst : String`, `TooltipCertificateIssuerSecond : String`, `TooltipCertificateProtocolVersion : String` |
| **DNS Fields (`4`)** | `DnsAnswer : String`, `DnsStatus : String`, `DnsType : String`, `DnsUpstream : String` |
| **Cookies & Stealth (`4`)** | `OriginalCookie : String`, `ModifiedCookie : String`, `AppliedStealthModeOptions : StealthModeOption`, `AppliedStealthModeOptionsString : String` |
| **Status / Classification Flags (`18`)** | `LogRecordType : LogRecordType`, `PostAppliedLogRecordType : Nullable<LogRecordType>`, `UsePostAppliedLogRecordType : Boolean`, `BlockType : LogRecordBlockType`, `RecordTypeDescription : String`, `Summary : String`, `IsRecordShown : Boolean`, `IsBlockedOrHtmlRemoved : Boolean`, `IsConnectionBased : Boolean`, `IsContentFilterRuleBased : Boolean`, `IsCookieBased : Boolean`, `IsCspBased : Boolean`, `IsDnsBased : Boolean`, `IsFromCache : Boolean`, `IsHttpsFilteringEnabled : Boolean`, `IsOutboundProxyUsed : Boolean`, `IsReplaceBased : Boolean`, `IsThirdParty : Boolean` |
| **Fired Rule Metadata (`11`)** | `Rule : String`, `Rules : String`, `RuleUI : String`, `RuleItems : List<...>`, `RuleTemplates : GeneratedRuleTemplates`, `IsRulesAvailable : Boolean`, `IsFiltersAvailable : Boolean`, `FiredFilterId : Int32`, `FiredFilter : String`, `FilterOnly : String`, `Language : String` |
| **Fired Rule Lists (`16`)** | `FiredBadFilterRules`, `FiredBasicContentRules`, `FiredContentRules`, `FiredCookieRules`, `FiredCspRules`, `FiredExtensionRules`, `FiredHlsRules`, `FiredJsonPruneRules`, `FiredPermissionsRules`, `FiredReferrerPolicyRules`, `FiredRemoveHeaderRules`, `FiredRemoveParamRules`, `FiredReplaceRules`, `FiredStealthRules`, `FiredUrlTransformRules`, `FiredXmlPruneRules` (all `List<...>`) |

*(Count check: `9 + 4 + 18 + 5 + 12 + 4 + 4 + 18 + 11 + 16 = 101` — exact match.)*

#### 2.3 Rule Generation API & DTO Contracts

| Type / Method | Signature / Fields |
|---|---|
| `Adguard.Core.Api.FilteringLogAction.FilteringLogAction` | `RuleTemplates : List<RuleTemplate>`, `AllowedOptions : AGRuleGenerationOptions`, `RequiredOptions : AGRuleGenerationOptions`, `SuggestedOptions : AGRuleGenerationOptions`, `Code : AGFilteringLogActionCode` |
| `Adguard.Core.Api.FilteringLogAction.RuleTemplate` | `TemplateStr : String` |
| `Adguard.UI.Model.RuleTemplate` | `TemplateId : String`, `Template : String` |
| `GeneratedRuleTemplates` (`Adguard.Service.Models.Model.AdBlocker`) | `Templates : List<String>`, `AllowedOptions`, `RequiredOptions`, `SuggestedOptions`, `Code : FilteringLogActionCode` |
| `core_rule_generator.GetFilteringLogAction` | Overloads: `()`, `(CookieModifiedEventArgs)`, `(HtmlElementRemovedEventArgs)`, `(String rule)` → `FilteringLogAction` |
| `core_rule_generator.GenerateRuleFromTemplate` | `(RuleTemplate ruleTemplate, AGRuleGenerationOptions generationOptions) → String` |
| `http_rule_gen_facade` | `GetGeneratedRuleTemplates(UInt64 requestId, Guid requestArgId) → GeneratedRuleTemplates`; `GetGeneratedRule(String ruleTemplateString, RuleGenerationOptions) → String` |
| `dns_rule_gen_facade` | `GetGeneratedRuleTemplates(UInt64 _, Guid requestArgId) → GeneratedRuleTemplates`; `GetGeneratedRule(String ruleTemplateString, RuleGenerationOptions) → String` *(maps `AGRGO_IMPORTANT → Important`, `AGRGO_DNSTYPE → DnsType`)* |
| `filtering_log_service` | `SetFilteringLogStatus(Boolean)`, `ClearLogRecordsDataCache()`, `ProcessPostApplyRules(List<...>, String ruleText) → List<...>`, `GetGeneratedRuleTemplates(UInt64, Guid, ContentType)`, `GetGeneratedRule(String, RuleGenerationOptions)`, `ResetRuleGenerationState()` |

#### 2.4 Verified Operational Constants

| Component | Constant Name | Exact Value | Purpose |
|---|---|---|---|
| `filtering_log_service` | cache limit (`A`) | `10000` (`Int32`) | Max cached backend log records (`"cache"`) |
| `filtering_log_service` | debug flags (`A`) | `14` (`DMF_SCRIPTLETS_DEBUG \| DMF_HTML_ELEMENT_IN_REMOVED_EVENT \| DMF_CONTENTSCRIPT_DEBUG`) | Enabled while Filtering Log window is open |
| `filtering_log_vm` | `MAX_RECORDS_COUNT` | `10000` | Max UI ring records displayed |
| `filtering_log_vm` | `AUTOCOMPLETE_RECORDS_COUNT` | `1000` | Recent records indexed for search autocomplete |
| `filtering_log_vm` | `AUTOCOMPLETE_ESCAPE_CHAR` / `SPLIT_CHAR` | `'\r'` / `' '` | Search autocomplete tokenizer delimiters |
| `filtering_log_vm` | `SEARCH_TEXT_THROTTLE_MILLISECONDS` | `500` ms (`"LogRecordSearchText"`) | Debounce delay for live search input |
| `filtering_log_vm` | `THROTTLE_POST_RULE_APPLY_TIMEOUT_SECONDS` | `1` s (`"throttle_post_apply"`) | Throttle window before re-evaluating existing rows against a newly added rule |
| `filtering_log_vm` | `REFRESH_AFTER_FILTER_RELOAD_TIMEOUT_MS` | `500` ms | Delay before refreshing filter display names after reload |
| `filtering_log_vm` | `GENERAL/NETWORK/PREVIEW/HTML_INDEX` | `0` / `1` / `2` / `3` | Tab indices inside `wpf_log_details_shell` |
| `preview_details_vm` | `MAX_PREVIEW_CONTENT_SIZE` | `3145728` B (`3 MiB`) | Hard cap on text/binary body preview |
| `preview_details_vm` | `MAX_LINE_LENGTH` | `1024` chars | Soft-wrap threshold for long minified lines |
| `preview_details_vm` | `LINE_BREAK_INVISIBLE_PLUS_CHAR` / `POSTFIX` | `'\u2064'` / `"/* LINE BREAK ADDED BY ADGUARD */"` | Marker appended to synthetic preview wraps |
| `preview_details_vm` | `MIN_IMAGE_WIDTH_PIXEL` / `HEIGHT` | `1` / `1` px | Minimum image dimensions rendered in Preview tab |
| `filter_editor_vm` | `BATCH_SIZE` / `BATCH_DELAY_MS` | `2000` / `10` ms | Incremental chunk size & yield delay for loading huge filter rule lists |
| `filter_editor_vm` | `COLLECTION_MODIFICATION_MAX_RETRIES` / `DELAY_MS` | `3` / `10` ms | Retry guard for concurrent `ObservableCollection` updates |
| `filter_editor_vm` | `RULES_EDITOR_UNDO_SIZE_LIMIT` | `2147483647` (`Int32.MaxValue`) | AvalonEdit undo stack limit |
| `filter_editor_vm` | `SEARCH_DISABLED_RULES` / `SEARCH_ENABLED_RULES` | `"status:disabled"` / `"status:enabled"` | Special search query tokens |
| `filter_editor_vm` | `ADGUARD_USER_FILTER_FILE_NAME` / `DNS` | `"adguard_user_filter.txt"` / `"adguard_dns_user_filter.txt"` | Default user-rule export filenames |
| `filter_editor_vm` | `NEW_ITEM_PLACEHOLDER_RULE_TEXT` | `"{NewItemPlaceholder}"` | WPF DataGrid new-row sentinel |

---

### 3. Control Flow, State Machine & Diagrams

```mermaid
flowchart TD
    OPEN["User Opens Filtering Log (OpenFilteringLog)"] --> DEV["SetFilteringLogStatus(true) -> AGDeveloperModeFlags = 14 (2|4|8)"]
    DEV --> STREAM["Live HTTP / DNS / Cosmetic / Cookie / HTML Events"]
    STREAM --> CACHE["filtering_log_service Cache (cap = 10,000)"]
    CACHE --> VM["filtering_log_vm (MAX_RECORDS_COUNT = 10,000, autocomplete = 1,000)"]
    VM --> FILTER["Search Throttle (500 ms) + Party / Status / ContentTypeUI (2047) Filters"]
    FILTER --> TABS["wpf_log_details_shell Tabs: General(0) | Network(1) | Preview(2) | Html(3)"]
    TABS --> PREVIEW["preview_details_vm (<= 3 MiB, wrap > 1024 chars w/ U+2064)"]
    VM --> GEN{"IsDnsBased?"}
    GEN -- "false" --> HTTPGEN["http_rule_gen_facade -> core_rule_generator"]
    GEN -- "true" --> DNSGEN["dns_rule_gen_facade (AGRGO_IMPORTANT / DNSTYPE)"]
    HTTPGEN --> DLG["add_rule_dialog (Templates + Option Checkboxes)"]
    DNSGEN --> DLG
    DLG --> APPLY["Save User Rule -> THROTTLE_POST_RULE_APPLY (1 s) -> ProcessPostApplyRules"]
    APPLY --> MARK["Set PostAppliedLogRecordType & UsePostAppliedLogRecordType = true"]
```

#### 3.1 Key Algorithms (Language-Agnostic Pseudocode)

```text
// 1. Incremental batch loader in filter_editor_vm (keeps UI responsive on 100k+ rules)
function load_filter_rules_batched(rules):
    vm.BeginFilterRulesBatchUpdate()
    try:
        for offset = 0; offset < rules.length; offset += BATCH_SIZE (2000):
            chunk = rules.slice(offset, BATCH_SIZE)
            retry = 0
            while true:
                try:
                    append_chunk_on_ui_dispatcher(chunk)
                    break
                catch CollectionModifiedException:
                    if ++retry > COLLECTION_MODIFICATION_MAX_RETRIES (3): rethrow
                    sleep_ms(COLLECTION_MODIFICATION_RETRY_DELAY_MS (10))
            yield_delay_ms(BATCH_DELAY_MS (10))
    finally:
        vm.EndFilterRulesBatchUpdate()

// 2. Preview text wrapping & size cap in preview_details_vm
function format_text_preview(raw_bytes):
    if raw_bytes.length > MAX_PREVIEW_CONTENT_SIZE (3145728):
        return truncate_or_disable_preview()
    lines = decode_utf8(raw_bytes).split_lines()
    out = []
    for line in lines:
        while line.length > MAX_LINE_LENGTH (1024):
            out.append(line[0..1024] + "\u2064" + "/* LINE BREAK ADDED BY ADGUARD */")
            line = line[1024..]
        out.append(line)
    return join(out, "\n")

// 3. Post-rule-apply update in filtering_log_vm
function on_rule_added_from_log(new_rule_text):
    debounce(key="throttle_post_apply", timeout_s=1):
        updated = filtering_log_service.ProcessPostApplyRules(current_records, new_rule_text)
        for rec in updated:
            rec.PostAppliedLogRecordType = rec.new_type
            rec.UsePostAppliedLogRecordType = true
```

#### 3.2 Thread Safety, Locking & Lifetime
- `SetFilteringLogStatus(true)` **must** be paired with `SetFilteringLogStatus(false)` on window close so `AGDeveloperModeFlags = 14` (`DMF_SCRIPTLETS_DEBUG | DMF_HTML_ELEMENT_IN_REMOVED_EVENT | DMF_CONTENTSCRIPT_DEBUG`) is turned off and normal browsing stops paying debug-event serialization overhead.
- `filtering_log_vm` throttles search (`500 ms`), filter-name refresh (`500 ms`), and post-apply re-evaluation (`1 s`) to prevent UI-thread stalls under heavy traffic bursts.
- `filter_editor_vm` wraps batch updates with `BeginFilterRulesBatchUpdate()` / `EndFilterRulesBatchUpdate()` and retries transient collection modifications up to `3` times (`10 ms` backoff) so concurrent background updates do not crash the grid.

---

### 4. Edge Cases, Workarounds & Failure Modes

| Condition / Failure | Observed Handling / Fallback | Impact if Omitted |
|---|---|---|
| Minified single-line JS/CSS/HTML response > `1024` chars in Preview | Hard-wrapped at `1024` chars with `'\u2064'` + `"/* LINE BREAK ADDED BY ADGUARD */"` | WPF `AvalonEdit` layout freezes on multi-megabyte single lines |
| Response body > `3 MiB` (`3145728` B) in Preview | Capped via `MAX_PREVIEW_CONTENT_SIZE` | Excessive memory spikes & UI lockup |
| `1×1` tracking pixel or 0-byte image | `MIN_IMAGE_WIDTH_PIXEL = 1` / `MIN_IMAGE_HEIGHT_PIXEL = 1` guard before rendering | Broken image decode / empty preview crash |
| Traffic storm > `10,000` events while Filtering Log open | Oldest records evicted at `MAX_RECORDS_COUNT = 10000` in both service & VM | Unbounded RAM growth |
| User creates rule from log while filter reload still in flight | `1 s` post-apply throttle + `500 ms` filter-name refresh debounce | Stale `FiredFilter` labels or redundant full-list scans |
| Filter list contains 100k+ rules in Filter Editor | Batched load (`2000` rules / `10 ms` yield) + `3×10 ms` retry | UI appears hung for seconds |
| Rule belongs to inactive/disabled filter group | `InactiveReason { LinkText, Route }` shows clickable warning pointing to enabling screen | User cannot tell why rule has no effect |
| Filter requires user consent (e.g., Annoyances) | `IsConsentNeeded` → `ShowConsentDialog` before enabling | Enables intrusive rule lists without consent |

---

### 5. Clean-Room Open-Source Design Spec

- **Module Boundaries:**
  1. `filtering_log_stream`: bounded ring buffer (`10,000` items, opt-in debug mode flag toggled only while panel is open, matching `DMF_SCRIPTLETS_DEBUG | DMF_HTML_ELEMENT_IN_REMOVED_EVENT | DMF_CONTENTSCRIPT_DEBUG`).
  2. `filtering_log_view`: virtualized table (`101`-field normalized record DTO grouped into Identity, App, HTTP, TLS/ECH, DNS, Cookies/Stealth, Flags, Rule Lists) with 4 detail tabs (`General`, `Network`, `Preview`, `Html`), `500 ms` debounced search, `1,000`-item autocomplete index, and `3 MiB` / `1024`-char safe preview formatter.
  3. `rule_builder_dialog`: unified HTTP + DNS rule template builder exposing `{ Block=0 | Unblock=1 }`, template picker, and option flags (`AllDomains`, `Important`, `Thirdparty`, `Appname`, `Removeparam`, `DnsType`).
  4. `filter_rule_editor`: virtualized/batched (`2000` / `10 ms`) editor supporting `status:enabled` / `status:disabled` queries, consent gate, inactive-reason deep links, unlimited undo, and Monaco/CodeMirror highlighting (including a clean-room AdBlock/DNS rule syntax grammar, improving upon AdGuard's reliance on built-in AvalonEdit `.xshd` files).
- **Intentional Redesigns:** Host Filtering Log and Filter Editor inside the same modern virtualized web UI (or lightweight detached Tauri window) using Monaco/CodeMirror + `@tanstack/react-virtual` instead of mixing Sciter + WPF/AvalonEdit.

---

### 6. Verification Test Vectors & Acceptance Criteria

| # | Input | Expected Output |
|---:|---|---|
| 1 | Open Filtering Log window | Calls `SetFilteringLogStatus(true)` and enables `AGDeveloperModeFlags = 14` (`2 \| 4 \| 8`); closing reverts to `false` |
| 2 | Stream `10,001` events into Filtering Log | Ring buffer caps at `10,000`; oldest record evicted; autocomplete indexes most recent `1,000` |
| 3 | Render `2,500`-char minified JS line in Preview tab | Wrapped at `1024`-char intervals with `U+2064` + `"/* LINE BREAK ADDED BY ADGUARD */"` |
| 4 | Open `4 MiB` response body in Preview tab | Blocked/truncated by `MAX_PREVIEW_CONTENT_SIZE = 3,145,728` B |
| 5 | Select DNS log entry and click Block/Unblock | Routes to `dns_rule_gen_facade`; maps `AGRGO_IMPORTANT -> Important (2)`, `AGRGO_DNSTYPE -> DnsType (32)` |
| 6 | Open Filter Editor with `10,000` rules | Loads in `5` batches of `2,000` with `10 ms` UI yield between batches |
| 7 | Type `status:disabled` in Filter Editor search | Filters strictly to disabled rules |
| 8 | Export AdBlocker vs DNS user rules | Defaults to `adguard_user_filter.txt` vs `adguard_dns_user_filter.txt` |

**Checklist:**
- [ ] All `101` `LogRecordUI` properties accounted for in clean-room DTO.
- [ ] All enums (`LogRecordType 0..5`, `LogRecordBlockType 0..17`, `ContentTypeUI 0..2047`, `RuleGenerationOptions 1..32`, `AGDeveloperModeFlags`) match exactly.
- [ ] All throttles, batch sizes, preview caps, and debug-flag lifecycle verified.
- [ ] `SetFilteringLogStatus(false)` always called on window close.

---

### 7. UI / AI Studio Contract

- **Filtering Log Toggles:** `ShowAllParties`, `ShowThirdParty`, `ShowFirstParty`, `ShowRegular`, `ShowModified`, `ShowUserRules`, `ShowModifiedMeta`, `ShowWhitelisted`, `ShowBlocked`, `IsAnyContentTypeUIShown`, plus `ContentTypeUI` bitmask pills (`HTML`, `CSS`, `Javascript`, `Ajax`, `Image`, `Media`, `Connection`, `HttpsTunnel`, `Cookie`, `DNS`, `Other`).
- **Rule Generator Checkboxes:** `AllDomains (1)`, `Important (2)`, `Thirdparty (4)`, `Appname (8)`, `Removeparam (16)`, `DnsType (32)`; action toggle `Block (0)` / `Unblock (1)`.
- **Filter Editor Queries & Exports:** `status:enabled`, `status:disabled`; export filenames `adguard_user_filter.txt` / `adguard_dns_user_filter.txt`; `InactiveReason { linkText, route }` deep-link banner; `ProgressSteps { SendingStep=0, SuccessStep=1, FailStep=2 }` modal states.

---

### 8. Open Questions, Known Gaps & Hand-Off Notes

- **Verified — No Custom AdBlock `.xshd`:** Scanned `Adguard.exe` (`Adguard.g.resources`), `Adguard.UI.dll`, `Adguard*.dll`, and `ICSharpCode.AvalonEdit.dll`; only AvalonEdit's `21` built-in `.xshd` definitions exist (`JavaScript`, `Json`, `HTML`, `CSS`, `XML`, etc.) with no custom AdGuard filter syntax `.xshd` embedded.
- **`UNVERIFIED` — Exact `INACTIVE_REASON_FACTORIES` & `TRACKING_FILTER_PRESET_MAP` Dictionary Entries:** Static readonly field names verified in `FilterEditorViewModel`; runtime dictionary population is inside SmartAssembly-obfuscated `.cctor` (`FilterEditorViewModel` nested classes `A..N`).
- **`UNVERIFIED` — Exact `LogRecordUI.RuleItems` & `StealthModeOption` Mapping Precedence:** Property types verified; per-record UI formatting helper delegates live in obfuscated helper classes inside `Adguard.UI.dll`.
- **Cross-Phase References:** Browser Companion Native Messaging & Tray/Toast UX → **`7.3`**.

---

## Micro-Phase `7.3` — Browser Companion (`Adguard.BrowserExtensionHost.exe`) & Tray / Toast UX
- **Status:** `[x] Verified` | **Depth:** `Spec Ready`
- **Targets:**
  - `Adguard.BrowserExtensionHost.exe` (`449,672` B) — SHA-256: `84401372333EE405C1A0D4450AD3593DE0DD961D36B9B89C4F873E48646DADCD`
  - `Adguard.Ipc.dll` (`85,128` B) — SHA-256: `7054EA63A031790EF1735D50DD0A3AAB1702E4A5A216D2A2E2C9342AD4676559`
  - `Adguard.Service.dll` (`911,496` B) — SHA-256: `8AF2904C6AAD7723E2CBFCCB402126CE756A44D9DE78E03C1191CC4B08883342`
  - `Adguard.exe` (`3,021,448` B) — SHA-256: `11EA08EB2C58D5BAF9ABCAE2A2AD4B53289E64545688093B7D3054C6EC8EFEE3`
  - `C:\ProgramData\AdGuard\HostManifests\com.adguard.browser_extension_host.nm-*-manifest.json` (`5` browser manifests)

### 1. Observed Anchors & Symbol Map

Every managed type, native messaging host class, IPC contract, and tray/toast anchor referenced in this micro-phase is mapped below. All remaining sections use semantic names.

| Managed Type / Artifact | Suggested Semantic Name | Binary / Path | Signature / Purpose | Verification Source |
|---|---|---|---|---|
| `Adguard.BrowserExtensionHost.Host.BasicHost` | `native_stdio_host` | `Adguard.BrowserExtensionHost.exe` | Native Messaging stdio framing (`4`-byte LE length + UTF-8 JSON), manifest writer (`{0}-{1}-manifest.json`), registry registrar | Reflection + IL |
| `Adguard.BrowserExtensionHost.Host.AssistantHost` | `assistant_host` | `Adguard.BrowserExtensionHost.exe` | Specializes `native_stdio_host` for Browser Assistant request dispatch | Reflection |
| `Adguard.BrowserExtensionHost.AssistantApi.AssistantApi` | `assistant_api_router` | `Adguard.BrowserExtensionHost.exe` | `API_VERSION = "1"`, default pause timeout `30 s`, parameter key constants, routes `CommandType` to handlers | Reflection |
| `Adguard.BrowserExtensionHost.AssistantApi.CommandHandlers` | `command_handlers` | `Adguard.BrowserExtensionHost.exe` | Production command executor delegating to `local_host_api_client` | Reflection |
| `Adguard.BrowserExtensionHost.AssistantApi.LocalCommandHandlers` | `local_mock_handlers` | `Adguard.BrowserExtensionHost.exe` | Offline/test stub backed by `Helpers/localConfig.json` & `Helpers/Sample Adguard CA.cer` | Reflection |
| `Adguard.BrowserExtensionHost.AssistantApi.LocalHostApplicationApiClient` | `local_host_api_client` | `Adguard.BrowserExtensionHost.exe` | WCF client implementing `IHostApplicationApiClient` → `AdguardSvc` | Reflection |
| `Adguard.BrowserExtensionHost.AssistantApi.AppStateCacheService` | `app_state_cache` | `Adguard.BrowserExtensionHost.exe` | Subscribes to service change events; caches `AppLocale`, `IsAuthorized`, `IsProtectionEnabled` | Reflection |
| `Adguard.BrowserExtensionHost.RepairConnection.RepairConnectionService` | `host_reconnect_service` | `Adguard.BrowserExtensionHost.exe` | Reconnect loop (`5000 ms` delay) recovering dropped IPC connections to `AdguardSvc` | Reflection |
| `Adguard.Ipc.Contract.IHostApplicationApi` / `IHostApplicationApiFacade` | `ipc_host_api_contract` | `Adguard.Ipc.dll` | `17`-method WCF contract connecting Browser Companion host to `AdguardSvc` | Reflection |
| `Adguard.Service.ExtensionHost.ExtensionHostService` | `service_extension_host` | `Adguard.Service.dll` | Server-side implementation: auth guard, `PauseFiltering`, `SetFilteringStatus`, `RemoveCustomRules`, CA cache, `ReportSite` | Reflection + IL call graph |
| `Adguard.Helpers.TaskbarMenu` | `tray_menu_controller` | `Adguard.exe` | System tray icon (`6` states), tooltip ticker, theme/power/session listeners, quick actions | Reflection |
| `Adguard.TrayPopupManager` | `tray_popup_manager` | `Adguard.exe` | `31` notification popup triggers covering protection, certs, drivers, DNS, updates & Browser API | Reflection |
| `Adguard.View.NotificationWindow.NotificationWindow` | `toast_popup_window` | `Adguard.exe` | Custom popup window (`AUTO_CLOSE_TIME_MILLISECONDS = 300000` / `5 min`) | Reflection |
| `Adguard.UI.Toast.BlockerNotificationActivator` | `windows_toast_activator` | `Adguard.exe` | `[ComVisible(true)]`, `[Guid("bd259e03-201b-4e55-be50-35700315e3ec")]` Action Center COM activator | Reflection |

---

### 2. Byte-Level Data Structures, Enums & Wire/IPC Contracts

#### 2.1 Native Messaging Stdio Wire Frame (`native_stdio_host`, IL-Verified)

| Offset | Size | Type | Field | Exact Encoding / Rule |
|---|---:|---|---|---|
| `+0x00` | `4` B | `uint32_le` | `length` | Write: `WriteByte(len & 0xFF)`, `(len >> 8) & 0xFF`, `(len >> 16) & 0xFF`, `(len >> 24) & 0xFF`; Read: `Stream.Read(4)` → `BitConverter.ToInt32` |
| `+0x04` | `length` B | UTF-8 | `json_payload` | Compact JSON of `RequestMessage` (inbound) or `ResponseMessage` (outbound), followed by `Stream.Flush()` |

#### 2.2 Registered Native Messaging Manifests & Registry Keys

Host ID: **`com.adguard.browser_extension_host.nm`** | Filename pattern: **`{0}-{1}-manifest.json`** | Executable: `C:\Program Files\AdGuard\Adguard.BrowserExtensionHost.exe` | Type: `"stdio"`.

| Browser (`Browser` enum) | Registry Key (`HKLM`) | Manifest File (`C:\ProgramData\AdGuard\HostManifests\`) | Allowed Extension IDs / Origins |
|---|---|---|---|
| `Chrome (0)` | `SOFTWARE\Google\Chrome\NativeMessagingHosts\com.adguard.browser_extension_host.nm` | `...-chrome-manifest.json` (`513` B) | `hhaeiccdiaojoofohjiennalnphobkaf`, `mkphddcgnalfkgjbklbepofehokofiek`, `fbohpolgemkbfphodcfgnpjcmedcjhpn`, `lcelghcpbepaoamjahfegdgocagfgpdi` (`chrome-extension://.../`) |
| `MSEdge (4)` | `SOFTWARE\Microsoft\Edge\NativeMessagingHosts\com.adguard.browser_extension_host.nm` | `...-msedge-manifest.json` (`574` B) | Same `4` Chrome origins **plus** `calilkfbhgibagenlbchfbiafnacldki` |
| `Firefox (1)` | `SOFTWARE\Mozilla\NativeMessagingHosts\com.adguard.browser_extension_host.nm` | `...-firefox-manifest.json` (`314` B) | `browserassistantbeta@adguard.com`, `browserassistant@adguard.com` |
| `Cliqz (2)` | *(manifest written; no HKLM key on host)* | `...-cliqz-manifest.json` (`314` B) | Same `2` Mozilla extension IDs |
| `Waterfox (3)` | *(manifest written; no HKLM key on host)* | `...-waterfox-manifest.json` (`314` B) | Same `2` Mozilla extension IDs |

#### 2.3 Native Messaging Enums

| Enum | Exact Values |
|---|---|
| `CommandType` (`0..13`, plus `StartApp` handler method) | `0=init`, `1=getCurrentAppState`, `2=setProtectionStatus`, `3=getCurrentFilteringState`, `4=setFilteringStatus`, `5=pauseFiltering`, `6=addRule`, `7=removeRule`, `8=removeCustomRules`, `9=openOriginalCert`, `10=reportSite`, `11=openFilteringLog`, `12=openSettings`, `13=updateApp` |
| `CommandResult` | `0=ok`, `1=error` |
| `ExtensionType` | `0=assistant`, `1=nativeAssistant` |
| `PlatformType` | `0=windows`, `1=mac` |
| `FeedbackAction` | `0=updateApplicationAppOnly`, `1=updateFilteringStatus` |
| `Browser` | `0=Chrome`, `1=Firefox`, `2=Cliqz`, `3=Waterfox`, `4=MSEdge` |
| `CertificateStatus` (`Adguard.Commons.BrowserExtensionHost`) | `0=valid`, `1=invalid`, `2=bypassed`, `3=notFound` |

#### 2.4 JSON DTO Schemas

| DTO | Exact JSON Fields (`json_key : C# Type`) |
|---|---|
| `BasicMessage` | `id : string`, `timestamp : DateTime`, `data : string` |
| `RequestMessage` *(inherits `BasicMessage`)* | `type : CommandType`, `parameters : Dictionary<string, ...>` |
| `ResponseMessage` *(inherits `BasicMessage`)* | `requestId : string`, `result : CommandResult`, `appState : ApplicationStateDto`, `parameters : object` *(ID formats: `"{0}_resp"`, `"ADG_APP_STATE_RESPONSE_MESSAGE_{0}"`)* |
| `InitDto` | `version : string`, `apiVersion : string` (`"1"`), `isValidatedOnHost : bool`, `platform : PlatformType` |
| `ApplicationStateDto` | `lastCheckTime : DateTime`, `isInstalled : bool`, `isRunning : bool`, `locale : string`, `isAuthorized : bool`, `isLicenseExpired : bool` *(OOS)*, `isProtectionEnabled : bool`, `feedbackAction : FeedbackAction` |
| `FilteringStateDto` | `IsFilteringEnabled : bool`, `IsHttpsFilteringEnabled : bool`, `IsPageFilteredByUserFilter : bool`, `CanChangeFilteringStatus : bool`, `OriginalCertIssuer : string`, `OriginalCertStatus : CertificateStatus` |
| `Manifest` | `name`, `description`, `path`, `type`, `allowed_origins`, `allowed_extensions`, `browser_specific_settings` |

**`RequestMessage.parameters` Keys (`assistant_api_router` constants):** `forceStartApp`, `domain`, `isEnabled`, `isHttpsEnabled`, `ruleText`, `url`, `port`, `referrer`, `userAgent`, `timeout` (default **`30`** s), `version`, `apiVersion`, `type`.

#### 2.5 `ipc_host_api_contract` (`IHostApplicationApiFacade`, `17` Methods — `1` Licensing Method OOS)

| Method Signature | Server Behavior (`service_extension_host`) |
|---|---|
| `FilteringStateDto GetCurrentFilteringState(string url, int port, string browserExecutable)` | Queries `ICoreApi.IsFiltered`, `IDomainsListService`, `UserFilterId` rules, and `GetOriginalCaCertificate` (extracts issuer CN via regex) |
| `bool GetProtectionStatus(int? browserPid)` | Checks global `ApplicationState` **and** whether `browserPid` is excluded via `GetNotFilteredApplications` |
| `bool SetProtectionStatus(bool isEnabled, int? browserPid)` | If enabling & browser excluded, flips `RouteTraffic = true` + publishes `ServiceFilteredApplicationEnabledMessage`; then starts/stops protection |
| `bool SetFilteringStatus(string url, string browserExecutable, bool isEnabled, bool isHttpsEnabled)` | Updates HTTPS exclusions list (`SaveDomainsList` + `ServiceHttpsFilteringStatusChangedMessage`) and page filtering (`ICoreApi.ChangeFilteringState` + `BrowserApiFilterRuleChangedMessage`) + `WaitForMessageArrive` |
| `bool PauseFiltering(string url, int timeout)` | Adds temporary in-memory whitelist rule (`BasicWhitelistRuleWithDomain(host)` → `ICoreApi.AddRule`), schedules removal via `ThreadingUtils.Delay(TimeSpan.FromSeconds(timeout))` |
| `bool AddRule(string ruleText)` / `bool RemoveRule(string ruleText)` | Calls `ICoreApi.AddRule` / `RemoveRule`; publishes `BrowserApiFilterRuleChangedMessage` |
| `bool RemoveCustomRules(string url)` | Reads `UserFilterId` rules, tests each with `ICoreApi.IsRuleApplied`, removes matches, publishes `BrowserApiFilterRuleChangedMessage` |
| `CACertificate GetOriginalCaCertificate(string domain, int port, string browserExecutable)` | Checks expiring in-memory `Cache`; on miss fetches via `ICoreApi.GetOriginalCaCertificate` |
| `string ReportSite(string url, string referrer, string userAgent, int browserProcessId)` | Builds `BrowserApiSendWebsiteReportMessage` → `IReportUrlService.CreateReportUrl` |
| `bool OpenFilteringLog()` / `bool OpenSettings()` / `bool UpdateApp()` | Schedules `ServiceOpenFilteringLogMessage` / `ServiceOpenSettingsMessage`, or publishes `ServiceOpenAboutTabMessage` |
| `string GetApplicationId()` / `string GetApplicationLocale()` / `bool CheckAccess()` | Returns client ID, UI locale, and caller authorization status |
| `LicenseInfo GetLicenseInfo()` | *(Out of Scope — licensing)* |

#### 2.6 Tray Icon States & Toast Activator (`Adguard.exe`)

- **Tray Icon Resources (`resources/icons/`):** `taskbar_load.ico`, `taskbar_warning.ico`, `taskbar_expired.ico`, `taskbar_pause.ico` / `taskbar_pause_n.ico`, `taskbar_work.ico` / `taskbar_work_n.ico`, `taskbar_update.ico` / `taskbar_update_n.ico` (`_n` = light/dark theme variant). Exact literal keys in `TaskbarMenu`: `IconLoadTaskbar`, `IconWarningTaskbar`, `IconExpiredTaskbar`, `IconPauseTaskbar`, `IconWorkTaskbar`, `IconUpdateTaskbar`, `UPDATE_ICON_THROTTLE_KEY = "UpdateIconThrottleKey"`, `TOOLTIP_UPDATE_INTERVAL_MS = 30000` (`30 s`).
- **Host CLI Registration Flags (`Adguard.Commons.ToolsConstants`):** `/register` (`BROWSER_EXTENSION_HOST_ARG_REGISTER`), `/unregister` (`BROWSER_EXTENSION_HOST_ARG_UNREGISTER`), host name `com.adguard.browser_extension_host.nm`, description `"Adguard.BrowserExtensionHost app"`.
- **`tray_popup_manager` Notification Methods (`31` total; `28` in-scope):** `ShowPushNotification`, `ShowBlockRequestPopup`, `ShowUpdatedProgramPopup`, `ShowOldOsUpdateWarning`, `ShowUpdatedFiltersAndExtensionsPopup`, `ShowEvCertificateIgnoredPopup`, `ShowUnknownCertificateDetectedPopup`, `ShowUpdateSuccessPopup`, `ShowCriticalUpdateErrorPopup`, `ShowDownloadUpdateErrorPopup`, `ShowCheckUpdateErrorPopup`, `ShowGeneralUpdateError`, `ShowDriverFailedPopup`, `ShowHideWindowPopup`, `ShowAdvancedSettingsSaveErrorPopup`, `ShowSettingsUpgradeFailedPopup`, `ShowLanguageSpecificFilterAutoActivatedPopup`, `ShowBrowserApiFilterRuleChangedPopup`, `ShowBrowserApiNotAuthorizedPopup`, `ShowHttpsFilteringStatusChangedPopup`, `ShowConnectionErrorPopup`, `ShowProxyPortBusyPopup`, `ShowDnsProxyInitializationFailedPopup`, `ShowSettingsCanBreakApplicationsCompatibilityPopup`, `ShowSocks5ProxyExceptionPopup`, `ShowDnsFilteringStateChangedByWifiExclusionsPopup`, `ShowFilteredAppEnabledPopup`, `ShowEnableDnsModuleAndDefaultDnsServerPopup` *(3 license/trial popups excluded as Out of Scope)*.
- **Windows Toast COM Activator:** `BlockerNotificationActivator` — `CLSID = {bd259e03-201b-4e55-be50-35700315e3ec}`, `[ComVisible(true)]`.
- **Custom Popup Auto-Close:** `NotificationWindow.AUTO_CLOSE_TIME_MILLISECONDS = 300000` (`5 min`).

---

### 3. Control Flow, State Machine & Diagrams

```mermaid
sequenceDiagram
    participant EXT as Browser Extension (Chrome/Edge/Firefox)
    participant HOST as Adguard.BrowserExtensionHost.exe (stdio)
    participant SVC as ExtensionHostService (AdguardSvc WCF)
    participant CORE as AdguardCore (ICoreApi)

    EXT->>HOST: [4B LE len] + {"type":5,"parameters":{"url":"https://ex.com","timeout":30}}
    HOST->>SVC: PauseFiltering("https://ex.com", 30)
    SVC->>SVC: Monitor.Enter + CheckAccess()
    alt unauthorized
        SVC-->>EXT: Publish ServiceBrowserApiNotAuthorizedMessage + return false
    else authorized
        SVC->>CORE: BasicWhitelistRuleWithDomain("ex.com") -> AddRule(temp_rule)
        SVC->>SVC: Delay(30 s) -> RemoveRule(temp_rule)
        SVC-->>HOST: true
        HOST-->>EXT: [4B LE len] + {"requestId":"..._resp","result":0,"appState":{...}}
    end
```

#### 3.1 Key Algorithms (Language-Agnostic Pseudocode)

```text
// 1. Native Messaging stdio framing (BasicHost)
function read_frame(stdin):
    hdr = read_exact(stdin, 4)
    if hdr.length < 4: return EOF
    len = hdr[0] | (hdr[1] << 8) | (hdr[2] << 16) | (hdr[3] << 24)
    body = read_exact(stdin, len)
    return json_parse(utf8_decode(body))

function write_frame(stdout, message_obj):
    payload = utf8_encode(json_stringify(message_obj))
    n = payload.length
    stdout.write_byte(n & 0xFF)
    stdout.write_byte((n >> 8) & 0xFF)
    stdout.write_byte((n >> 16) & 0xFF)
    stdout.write_byte((n >> 24) & 0xFF)
    stdout.write(payload, 0, n)
    stdout.flush()

// 2. Temporary pause vs persistent per-site allowlist (ExtensionHostService)
function pause_filtering(url, timeout_s = 30, client_id):
    lock(sync_root):
        if not access_service.check_access(client_id):
            publish(ServiceBrowserApiNotAuthorizedMessage)
            return false
        host = get_host(url)
        rule = core_api.basic_whitelist_rule_with_domain(host)
        core_api.add_rule(rule)                // ephemeral; NOT saved to UserFilterId DB
        schedule_delay(timeout_s, () => core_api.remove_rule(rule))
        return true
```

#### 3.2 Thread Safety, Locking & Lifetime
- `service_extension_host` guards every mutating command (`PauseFiltering`, `SetFilteringStatus`, `AddRule`, `RemoveRule`, `RemoveCustomRules`, `GetOriginalCaCertificate`) with `Monitor.Enter` / `Monitor.Exit`.
- `host_reconnect_service` runs a `5000 ms` retry loop when the WCF pipe to `AdguardSvc` disconnects (`DisconnectedMessage`, `ClientConnectionErrorMessage`, `ServiceStoppedMessage`).
- `tray_menu_controller` serializes icon swaps under `m_IconSyncRoot` with a throttle key (`UPDATE_ICON_THROTTLE_KEY`) and handles `SessionSwitchEventArgs` / `PowerModeChangedEventArgs` safely across sleep/resume.

---

### 4. Edge Cases, Workarounds & Failure Modes

| Condition / Failure | Observed Handling / Fallback | Impact if Omitted |
|---|---|---|
| Unauthorized extension or invalid client ID | Publishes `ServiceBrowserApiNotAuthorizedMessage` and returns `false` | Silent failure or unauthorized rule injection |
| Browser process is currently excluded from filtering when user clicks "Enable Protection" | Automatically flips `RouteTraffic = true` and notifies via `ServiceFilteredApplicationEnabledMessage` | Toggle appears broken because browser stays unrouted |
| Service restarted while browser extension stays open | `host_reconnect_service` reconnects every `5000 ms` | Extension stuck permanently disconnected |
| `pauseFiltering` omits `timeout` parameter | Uses `assistant_api_router` default `30` seconds | Indefinite pause or error |
| Custom HTTPS exclusion added/removed via extension | Updates `IDomainsListService` + emits `ServiceHttpsFilteringStatusChangedMessage` (syncs Sciter UI) | UI & backend diverge |
| Partial / EOF read on stdio pipe | Browser closed tab/host — exits read loop cleanly without spinning | Orphaned `BrowserExtensionHost.exe` process |
| `NotificationWindow` ignored by user | Auto-closes after `300,000 ms` (`5 min`) | Stale popups pile up |

---

### 5. Clean-Room Open-Source Design Spec

- **Module Boundaries:**
  1. `native_msg_host`: minimal cross-platform stdio host implementing 4-byte LE framing, manifest generator (Chromium `allowed_origins` + Firefox `allowed_extensions`), and auto-reconnecting IPC client (`5 s` backoff) speaking the `14` `CommandType` commands (`0..13`).
  2. `extension_bridge_service`: daemon-side handler separating **ephemeral pause** (in-memory domain allowlist rule + timer) from **persistent per-site toggles** (saved user rules + HTTPS exclusions list), guarded by a mutex + auth check and publishing UI sync events.
  3. `tray_and_toast_host`: OS tray controller with `6` state icons (`idle/working/paused/warning/update/loading`), theme-aware icon variants, tooltip ticker, session/power hooks, and Action Center toast activator (`5 min` fallback popup auto-close).
- **Intentional Redesigns:** Replace WCF Named Pipe client with a lightweight cross-platform JSON-RPC / gRPC local socket (Unix socket / Windows Named Pipe with DACL) matching the exact same `14`-command Browser Companion schema.

---

### 6. Verification Test Vectors & Acceptance Criteria

| # | Input | Expected Output |
|---:|---|---|
| 1 | Encode `{"type":1}` (10 bytes UTF-8) via `write_frame` | Exact bytes: `0A 00 00 00 7B 22 74 79 70 65 22 3A 31 7D` |
| 2 | Check Chrome vs Edge manifest on disk | Chrome has `4` `chrome-extension://` origins; Edge has `5` (adds `calilkfbhgibagenlbchfbiafnacldki`) |
| 3 | Check Firefox manifest on disk | Uses `allowed_extensions` array with `browserassistantbeta@adguard.com` & `browserassistant@adguard.com` |
| 4 | Call `pauseFiltering("https://example.com", 30)` | Adds temporary whitelist rule for `example.com`; removes it after `30 s` without altering saved user rules DB |
| 5 | Call `setFilteringStatus("https://example.com", ..., isEnabled, isHttpsEnabled=false)` | Persists `example.com` into HTTPS exclusions & publishes `ServiceHttpsFilteringStatusChangedMessage` |
| 6 | Kill service pipe while host running | `host_reconnect_service` retries at `5000 ms` intervals |
| 7 | Inspect `BlockerNotificationActivator` COM metadata | `CLSID = bd259e03-201b-4e55-be50-35700315e3ec`, `ComVisible = true` |

**Checklist:**
- [ ] Exact 4-byte LE stdio framing matches Chrome/Edge/Firefox Native Messaging spec and `BasicHost` IL.
- [ ] All `5` manifests and `14` `CommandType` commands (`0..13`) documented with exact JSON keys.
- [ ] Ephemeral `pauseFiltering` vs persistent `setFilteringStatus` & `removeCustomRules` verified in `ExtensionHostService`.
- [ ] Tray icon states, `31` popup triggers, `5 min` auto-close, and toast activator GUID recorded.

---

### 7. UI / AI Studio Contract

- **Browser Companion Status:** reflects `ApplicationStateDto { isInstalled, isRunning, locale, isAuthorized, isProtectionEnabled }` and `FilteringStateDto { isFilteringEnabled, isHttpsFilteringEnabled, isPageFilteredByUserFilter, canChangeFilteringStatus, originalCertIssuer, originalCertStatus }`.
- **Tray Menu Actions:** open main window, toggle protection, pause/resume, toggle debug log mode, reset statistics, export logs, reset settings, check updates, exit (mirrors `tray_menu_controller`).
- **Toast Notification Categories:** mapped directly from `tray_popup_manager`'s `28` in-scope events (unsafe request blocked, unknown/EV cert, driver/DNS/proxy errors, rule changed by Browser API, filtered app auto-enabled, updates).

---

### 8. Open Questions, Known Gaps & Hand-Off Notes

- **`UNVERIFIED` — Exact `PauseFiltering` Timer Cancellation on Early Resume:** `ExtensionHostService.A(string, int)` schedules `ThreadingUtils.Delay(TimeSpan.FromSeconds(timeout))`; SmartAssembly-obfuscated closure `b` holds the exact removal body (decompilation of obfuscated string/closure logic omitted; `ICoreApi.RemoveRule` pattern matches `RemoveRule`).
- **`UNVERIFIED` — Exact `TrayPopupManager` Localized Strings & Toast XML Templates:** Resource strings reside in SmartAssembly-obfuscated `Resources.resources` + `toast.baml`; all `31` trigger method names and the COM activator GUID are verified directly.
- **Verified — `TaskbarMenu` Literal Constants:** `ICON_*_TASKBAR_NAME`, `UPDATE_ICON_THROTTLE_KEY = "UpdateIconThrottleKey"`, and `TOOLTIP_UPDATE_INTERVAL_MS = 30000` (`30 s`) verified directly via reflection; only `UPDATE_ICON_THROTTLE_DELAY` (`TimeSpan`, initialized in `.cctor`) remains `UNVERIFIED`.
- **Track 7 Complete:** All **`30 / 30`** micro-phases across Tracks `1`–`7` are now `[x] Verified` | `Spec Ready`!

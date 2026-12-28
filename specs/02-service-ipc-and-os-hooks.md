# Track 2 — Windows Service, WCF IPC & OS Integration

> **Binaries (Portable Paths & SHA-256):**
> - `C:\Program Files\AdGuard\AdguardSvc.exe` (`404,104` B) — `sha256: af937e1540c2246f1d7d7a0a5229a6991b3ac7d5e7e63638f1f6a8498387bd53`
> - `C:\Program Files\AdGuard\Adguard.Service.dll` (`911,496` B) — `sha256: 8af2904c6aad7723e2cbfccb402126ce756a44d9de78e03c1191cc4b08883342`
> - `C:\Program Files\AdGuard\Adguard.Ipc.dll` (`85,128` B) — `sha256: 7054ea63a031790ef1735d50dd0a3aab1702e4a5a216d2a2e2c9342ad4676559`
> - `C:\Program Files\AdGuard\Adguard.Commons.dll` (`334,984` B) — `sha256: d3cc36e959483485fae871987ad2ae4d3f1d3786c89d9c5983a9432fab2a6546`
> - `C:\Program Files\AdGuard\AdGuard.Utils.dll` (`2,076,296` B) — `sha256: 846fcc89d6f1b9b672da3029dc3e0d8103f59e9da0abd664b3aad596b3970a0b`
> - `C:\Program Files\AdGuard\Adguard.CoreApi.dll` (`100,488` B) — `sha256: 5e88119ba9f52f5d5743951b03f291132c8ee147dc20cc3dd680d972284469d0`
> - `C:\Program Files\AdGuard\Adguard.Tools.exe` (`399,496` B) — `sha256: 3ba41b27f1cfb83e5eaa0784f9132eac48d657af3008f86a42fdd947101b021b`
> - `C:\Program Files\AdGuard\AdGuard.Updater.dll` (`708,232` B) — `sha256: af06034ef2027c454cbb73dde69c3f17e54d211e050458d59e69230add4dbd70`
> - `C:\Program Files\AdGuard\AdGuard.Launcher.exe` (`405,640` B) — `sha256: efd41c21d4a8506d43c53c48d4753302484131c782e13c0b47ba677c4e4ac983`
> - **Out of Scope:** Software licensing, activation keys, trial checks, DRM, OAuth/account auth, and telemetry upload protocols.

---

## Micro-Phase `2.1` — Service Boot, DI Container & Orchestration Lifecycle
- **Status:** `[x] Verified` | **Depth:** `Spec Ready`
- **Targets:** `AdguardSvc.exe` (`sha256: af937e1540c2246f...`), `Adguard.Service.dll` (`sha256: 8af2904c6aad7723...`), `Adguard.CoreApi.dll` (`sha256: 5e88119ba9f52f5d...`)

### 1. Observed Anchors & Symbol Map

*(Managed .NET assemblies — no raw Ghidra `FUN_*`/`DAT_*`/`LAB_*` symbols apply; all anchors are CLR types/methods verified by reflection & IL inspection.)*

| CLR Type / Method | Assembly | Purpose | Verification Source |
|---|---|---|---|
| `AdguardSvc.AdguardService` | `AdguardSvc.exe` | `ServiceBase` host (`CanHandlePowerEvent = true`, `CanHandleSessionChangeEvent = true`), deletes stale `Locations.PendingFlagFile`, resets `JobManager.ResetTimer` on power events | IL / reflection |
| `AdguardSvc.ProjectInstaller` | `AdguardSvc.exe` | `ServiceProcessInstaller` + `ServiceInstaller` registration | IL / reflection |
| `Adguard.Service.ServerServiceLocator` (`.cctor`, `e` [2284 B IL], `Start`, `Stop`, `get_IoC`, `get_Hub`) | `Adguard.Service.dll` | Composition root populating `TinyIoCContainer.Current` and `ITinyMessengerHub` | IL / reflection |
| `Adguard.Service.Filtering.NetworkFilteringService` (`Start`, `Stop`, `Reset`, `ReinstallSslCertificate`, `PerformSafebrowsingUpdate`, `PerformCrliteUpdate`) | `Adguard.Service.dll` | Orchestrates DNS → Cert → CoreApi → Driver lifecycle and classified failure recovery | IL / reflection |
| `Adguard.CoreApi.Api.CoreApi` (`StartNetworkFiltering`, `StopNetworkFiltering`, `ReloadNetworkFiltering`, `UpdateCurrentFilteringConfiguration`) | `Adguard.CoreApi.dll` | Native CoreLibs + driver start/stop/hot-reconfig bridge | IL / reflection |

### 2. Byte-Level Data Structures, Enums & Wire/IPC Contracts

#### A. Lifecycle Enums (`Adguard.Commons.dll`)
| Enum | Name | Value | Meaning |
|---|---|---:|---|
| `FilteringStatus` | `Starting` | `0` | Startup sequence in progress |
| `FilteringStatus` | `Filter` | `1` | Running and actively filtering |
| `FilteringStatus` | `Stopping` | `2` | Teardown in progress |
| `FilteringStatus` | `Stopped` | `3` | Stopped cleanly (or after fatal failure) |
| `FilteringStatus` | `Error` | `4` | Encountered startup/runtime error |
| `FilteringStatus` | `Restarting` | `5` | Hot-restart or slow-path listener replacement |
| `RestartReason` | `SettingsChanged` | `0` | General configuration change |
| `RestartReason` | `DnsProtectionEnabled` / `Disabled` | `1` / `2` | DNS module toggle |
| `RestartReason` | `AdblockingEnabled` / `Disabled` | `3` / `6` | Ad-blocking toggle |
| `RestartReason` | `TrackingProtectionEnabled` / `Disabled` | `4` / `7` | Tracking/stealth toggle |
| `RestartReason` | `AnnoyancesBlockingEnabled` / `Disabled` | `5` / `8` | Annoyances toggle |

#### B. `TinyIoC` DI Registration Map (`ServerServiceLocator.e`, `2,284` B IL)
| Subsystem | Registered Bindings (`Interface -> Implementation`) |
|---|---|
| Native Providers & Serialization | `DatabaseOpenHelper`, `CoreLibsDllProvider`, `DnsLibsDllProvider`, `FilterManagerDllProvider`, `ISerializer<T> -> JsonSerializerExt`, `ISerializer<T> -> ProtobufSerializer`, `ILocalFilterListManager -> LocalFilterListManager`, `IDataMapper`, `IPreferencesMapper`, `IProtobufPreferenceService`, `IPreferencesService -> PreferencesService`, `IProtocolMigrationManagerService -> ProtocolMigrationManagerService` |
| IPC & Errors | `ICommunicationService -> CommunicationService`, `IErrorHandlerService -> ErrorHandlerService`, `IAccessService -> AccessService`, `IUriSchemeRegistrationService -> UriSchemeRegistrationService`, `IAgentLaunchService -> AgentLaunchService`, `IApplicationService -> (obf w)`, `IApplicationStartupService -> ApplicationStartupService`, `IWorkSessionService -> WorkSessionService` |
| Settings & Export/Import | `IProtectionSettingsService`, `IManagedUsersService`, `IUserscriptSettingsService`, `IAnnoyancesSettingsService`, `IGeneralSettingsService`, `INetworkConfigurationService`, `IAppManagementSettingsService`, `IDnsSettingsService`, `IWizardSettingsService`, `IAdvancedSettingsService`, `IWindowsAdvancedSettingsDefaultsService`, `IWindowsAdvancedSettingsService`, `IDomainsListService`, `IComplementDomainService`, `ISettingService`, `ISettingsImportService`, `ISettingsExportService`, `ISettingsConfiguration{Create,Save,Pull}Helper`, `IGenericStrategyService`, `ISettingsUrl{GeneratorFactory,ParserFactory,Factory}`, `IEntireConfigurationService`, `UpgradeActions`, `UpgradeService` |
| Filters & FLM | `IFilterManagerConfigurationService`, `IFilterManager{State,StateNotCached,,NotCached}Service`, `IFilterManagerCache<,>` (4 registrations), `ILocalFilterTrackingHelper`, `IFilterSubscriptionParser`, `I{Standard,Dns}FilterSubscription{State,}Service`, `IFilterSubscription{State,}Service -> *Router`, `IFilterLanguageGroupsService`, `ILanguageFilterDetectorService`, `IFilterlistProcessorCallbacks`, `IMetaFilterlistProcessorCallbacks` |
| Filtering, Drivers & Core | `IExtendedDriverInstaller -> AdGuardDriverInstaller`, `IDriverApi -> DriverApi`, `INfRulesApi -> NfRulesApi`, `IDriverManagementService -> DriverManagementService`, `ICoreApi -> CoreApi`, `ICoreApiConfigurationService -> CoreApiConfigurationService`, `INetworkFilteringService -> NetworkFilteringService`, `ICertificateService -> CertificateService`, `IBrowsingSecurityService`, `ISafebrowsing{RequestCallback,Service}`, `ICRLiteHttpRequestCallback`, `ICrliteService`, `IWindowsTrackingBlockingService`, `IRegistrySnapshot{,Store}Service`, `IVpnNotificationService` |
| DNS | `IDnsApi -> DnsApi`, `ISystemDnsService -> SystemDnsService`, `ITestDnsServerService -> TestDnsServerService`, `IDnsApiConfigurationService -> DnsApiConfigurationService`, `IDnsProxyServerCallbackConfiguration -> DnsProxyServerCallbackHandler`, `IDnsApiUtils` |
| Userscripts & Browser API | `IUserscriptService`, `IGmStorage -> CoreGmStorage`, `IUserScriptStateService`, `IUserscriptParser`, `IUserscriptParserService`, `IUserscriptParserDownloadCallback`, `IBrowserApi -> BrowserApi`, `IExtensionHostService -> ExtensionHostService`, `IBrowserService -> BrowserService`, `IReportUrlService`, `ISendWebsiteReportMessageHandler` |
| Apps, Trackers, Log & Stats | `IApplicationsLists{Cache,}Service`, `IApplicationsFiltering{,Problem}StatusService`, `IApplicationsManagementService`, `IWindowsManagementService`, `IApplicationMetaService`, `IApplicationsStateService`, `IMultiApplicationService`, `IParentProcessesPathsService<,>`, `IProcessPathService`, `IApplicationFactory`, `ITrackersService`, `ICompaniesService`, `ICompanyLocalizationService`, `IFilteringLogRuleGenerator`, `IFilterProcessor`, `IOriginalTlsInfoDataCache`, `ILogRecordConstructor`, `IFilteringLogService`, `StatisticsDatabaseOpenHelper`, `IStatistics{Preferences,Settings,}Service`, `ICollectedStatisticsRuntimeBuffer`, `I{Adblock,Dns}StatisticsCollectorService`, `IFileWatcher -> PollingFileWatcher`, `IPathMonitor -> PathMonitor` |
| Jobs, Updates & Out-of-Scope | `JobManager`, `IJobService`, `IUpdateConfigurationService`, `UpdateConfiguration -> ServiceUpdateConfiguration`, `IUpdateService`, `IPushNotificationService`, `IRateUsService{State,}`, *(Out-of-Scope: `ILicenseService`, `IAuthenticationService`, `ITelemetry{State,}Service`, `ICrashReportService`, `IDevCrashService`, `IBackendClient`)* |

- **Internal Bus (`TinyMessenger`):** `PreferenceChangedMessage`, `ForcedFilteringReloadNeededMessage`, `ProxyServerRestartingMessage`, `LocalApiHostAddressesChangedMessage`.

### 3. Control Flow, State Machine & Diagrams

```mermaid
sequenceDiagram
    participant SCM as Windows SCM
    participant Svc as AdguardService
    participant Loc as ServerServiceLocator
    participant NFS as NetworkFilteringService
    participant DNS as IDnsApi
    participant Core as CoreApi / ProxyServer
    participant Drv as IDriverApi / NfRulesApi

    SCM->>Svc: OnStart()
    Svc->>Svc: Delete stale PendingFlagFile, enable Power/Session events
    Svc->>Loc: get_IoC() -> TinyIoC registrations -> Start()
    Loc->>Loc: Delay -> DetectAndCleanupRebootBeforeUpdate -> DoUpgrade -> SystemWorkarounds
    Loc->>Loc: Start WCF Named Pipe Server + MakeServiceAccessible + DeleteUnusedDriverFileIfNeeded
    Loc->>NFS: StartAutomaticallyIfNeeded() -> Start()
    NFS->>DNS: StartDnsFiltering() -> collect DnsProxyPorts + FlushDnsCache async
    NFS->>NFS: GetCurrentCertificate() / InstallCertificate() if needed
    NFS->>Core: StartNetworkFiltering(CoreApiConfiguration)
    Core->>Drv: Install (if needed) -> DriverApi.Start() -> InitNfHandlerOptions
    Core->>Core: ProxyServer.Start() (bind listener sockets)
    Core->>Drv: NfRulesApi.AddRules() -> CloseEstablishedUdpConnections()
    NFS-->>Loc: Status = Filter (1), publish NetworkFilteringStartedMessage
    Note over NFS,Core: Hot-Reload: Filter/Rule edits -> PrepareForReconfig() + ReconfigFiltering() (no socket drop)<br/>Slow-Path: Port/Mode/Cert edits -> New ProxyServer + Close old + Refresh rules + FlushDnsCache
```

- **Failure Recovery & Rollback:**
  - Partial failure inside `CoreApi.StartNetworkFiltering` checks `IProxyServer.IsStarted` and calls `StopNetworkFiltering()` to avoid half-started interception.
  - `NetworkFilteringService` classifies faults: **Driver failure** (`0x06000939` → `ServiceDriverFailedMessage`), **Proxy port conflict** (`0x0600093a`/`094d` → find free port, update `FilteringMode`, emit `ServiceWrongProxyPortMessage { Port }`), **Invalid SSL cert** (`0x06000938` → `ReinstallSslCertificate()`).
  - Failed `Start()` schedules a delayed retry via `ThreadingUtils.Delay`.
- **Thread Safety & Shutdown Order:** `NetworkFilteringService.Start`/`Stop` execute under a `Monitor` lock. `Stop()` tears down `ICoreApi.StopNetworkFiltering()` → `IDnsApi.StopDnsFiltering()` → `DnsUtils.FlushDnsCache()` → `IWorkSessionService.StopSession()`. `ServerServiceLocator.Stop()` broadcasts `ServiceStoppedMessage`, stops network polling and driver monitors, and disposes `TinyIoCContainer`.

```text
function start_network_filtering(cfg):
    lock(sync_root):
        status = FilteringStatus.Starting (0)
        try:
            dns_ports = dns_api.start_dns_filtering(cfg.dns)
            flush_dns_cache_async()
            cert = cert_service.get_or_install_certificate(cfg.tls)
            core_api.start_network_filtering(cfg.with_dns_ports(dns_ports).with_cert(cert))
            // Order inside CoreApi: install driver -> start driver -> bind proxy sockets -> push rules -> close existing UDP
            status = FilteringStatus.Filter (1)
            publish(NetworkFilteringStartedMessage)
        catch DriverException:
            rollback_if_started(); status = Error (4); publish(ServiceDriverFailedMessage)
        catch PortInUseException ex:
            rollback_if_started(); status = Error (4); publish(ServiceWrongProxyPortMessage { Port: ex.Port })
        catch InvalidSslCertException:
            rollback_if_started(); cert_service.reinstall_ssl_certificate(); schedule_delayed_retry()
```

### 4. Edge Cases, Workarounds & Failure Modes

| Condition / Failure | Observed Handling / Fallback | Impact if Omitted |
|---|---|---|
| Sleep / hibernate resume | `OnPowerEvent` calls `JobManager.ResetTimer` | Scheduled filter updates stall after wake |
| Proxy port already bound | Catches conflict, probes alternate free port, notifies tray via `ServiceWrongProxyPortMessage` | Service stays stuck in `Error (4)` |
| Half-started proxy on exception | Immediately calls `CoreApi.StopNetworkFiltering()` if `IsStarted` | Traffic blackholed into half-initialized driver/proxy |
| Rapid bursts of UI settings changes | `ThrottleEvent.Throttle` coalesces before firing `ForcedFilteringReloadNeededMessage` | Thrashing reloads drop active browser sessions |

### 5. Clean-Room Open-Source Design Spec
- Use `Microsoft.Extensions.DependencyInjection` (or explicit typed factory) instead of reflection-scanning `TinyIoC`, and `System.Threading.Channels` for typed internal events.
- Enforce strict startup order: `Logger → CertStore → Local DNS Proxy → Bind HTTP/TLS Proxy Sockets → Start Driver + Push Rules + Reset Existing Connections` (bind sockets *before* pushing redirect rules).
- Debounce preference changes (`1–2 s`), hot-swapping filter engines atomically without dropping live TCP/TLS sockets.

### 6. Verification Test Vectors & Acceptance Criteria

| Test Vector | Input | Expected Output |
|---|---|---|
| Cold boot | `Start()` on clean install | `FilteringStatus` transitions `Starting (0) → Filter (1)`; DNS bound before driver rules pushed |
| Proxy port occupied | Bind dummy TCP listener on configured port before `Start()` | Emits `ServiceWrongProxyPortMessage` with conflicting port; rolls back cleanly |
| Rule-only edit | Add 1 user rule while active HTTP/2 stream is open | `ReconfigFiltering()` applies rule without closing existing listener or stream |
| Clean stop | `Stop()` | `CoreApi` stopped → `DnsApi` stopped → DNS cache flushed → `FilteringStatus == Stopped (3)` |

### 7. UI / AI Studio Contract
- **Status Enum:** `FilteringStatus` (`Starting=0`, `Filter=1`, `Stopping=2`, `Stopped=3`, `Error=4`, `Restarting=5`).
- **Push Alerts:** `ServiceDriverFailedMessage`, `ServiceWrongProxyPortMessage { Port }`, `ServiceDnsProxyInitializationFailedMessage`, `ServiceUnknownCertificateDetectedMessage`.

### 8. Open Questions, Known Gaps & Hand-Off Notes
- **`UNVERIFIED`:** Exact numeric millisecond delay passed to `ThreadingUtils.Delay` inside `ServerServiceLocator.Start` and `NetworkFilteringService` retry helper `E` (obfuscated method bodies in `Adguard.Service.dll`). Out-of-scope DI services (`ILicenseService`, `IAuthenticationService`, `ITelemetry*`, `ICrashReportService`, `IDevCrashService`, `IBackendClient`) are listed only for completeness.

---

## Micro-Phase `2.2` — WCF Named Pipe IPC, RPC Contracts & Push Event Bus
- **Status:** `[x] Verified` | **Depth:** `Spec Ready`
- **Targets:** `Adguard.Ipc.dll` (`sha256: 7054ea63a031790e...`), `Adguard.Service.dll` (`sha256: 8af2904c6aad7723...`), `AdGuard.Utils.dll` (`sha256: 846fcc89d6f1b9b6...`), `Adguard.Service.Models.dll`

### 1. Observed Anchors & Symbol Map

| CLR Type / Method | Assembly | Purpose | Verification Source |
|---|---|---|---|
| `AdGuard.Utils.Ipc.IpcUtils` (`PublishService`, `CreateBinding`, `CreateSingletonMutex`, `CreateClientMutex`, `CreateServiceMessageExchangeWaitHandle`, `GetClientIdHeader`, `SetClientIdHeader`, `GetKeyHeader`) | `AdGuard.Utils.dll` | Named-pipe `ServiceHost` on `net.pipe://127.0.0.1/AdguardApiEndpoint`, mutexes & `Global\AdguardSMExchange_{0}` wait handles | Reflection |
| `AdGuard.Utils.Windows.ServiceSecurityUtils` (`MakeServiceAccessible`, `CheckIfServiceAccessible`) | `AdGuard.Utils.dll` | Configures DACL access across non-elevated desktop clients and SYSTEM service | Reflection |
| `Adguard.Ipc.NetDataContractFormatAttribute` | `Adguard.Ipc.dll` | Replaces `DataContractSerializer` with `NetDataContractSerializer` for polymorphic `ServiceMessage` types | Reflection |
| `Adguard.Utils.Ipc.Events.ServiceOperationContext` | `AdGuard.Utils.dll` | Carries per-call `ClientId` and `Key` WCF headers | Reflection |
| `Adguard.Ipc.Contract.IApplicationApi` | `Adguard.Ipc.dll` | Composes `ICommunicationApi` (`3`) + `IHostApplicationApiFacade` (`17`) + `IUiApplicationApiFacade` (`156`) = **`176` RPCs** | Reflection |
| `Adguard.Service.Facade.ApplicationApiServer` & `ApplicationApiServerWithWrappedExceptions` | `Adguard.Service.dll` | Server implementation + `FaultExceptionHelper` exception-to-fault wrapper | Reflection |
| `Adguard.Service.Models.Model.FilteringLog.LogRecord` | `Adguard.Service.Models.dll` | Filtering log DTO (`57` public properties) | Reflection |

### 2. Byte-Level Data Structures, Enums & Wire/IPC Contracts

#### A. Complete In-Scope RPC Contract Table (`168` In-Scope of `176` Total; `8` Excluded in Section 8)

**`ICommunicationApi` (`3 / 3` In-Scope):**
| Return | Method | Parameters | Faults |
|---|---|---|---|
| `Void` | `Connect` | `ClientIdentity clientIdentity` | — |
| `Void` | `Disconnect` | `Boolean isWantStopFiltering, Boolean leaveServiceRunning` | — |
| `List<ServiceMessage>` | `GetApplicationMessages` | *(none; uses `ClientId` header)* | — |

**`IHostApplicationApiFacade` (`16 / 17` In-Scope — `GetLicenseInfo` excluded):**
| Return | Method | Parameters | Faults |
|---|---|---|---|
| `Boolean` | `AddRule` | `String ruleText` | — |
| `Boolean` | `CheckAccess` | — | — |
| `String` | `GetApplicationId` | — | — |
| `String` | `GetApplicationLocale` | — | — |
| `FilteringStateDto` | `GetCurrentFilteringState` | `String url, Int32 port, String browserExecutable` | — |
| `CACertificate` | `GetOriginalCaCertificate` | `String domain, Int32 port, String browserExecutable` | — |
| `Boolean` | `GetProtectionStatus` | `Int32? browserPid` | — |
| `Boolean` | `OpenFilteringLog` | — | — |
| `Boolean` | `OpenSettings` | — | — |
| `Boolean` | `PauseFiltering` | `String url, Int32 timeout` | — |
| `Boolean` | `RemoveCustomRules` | `String url` | — |
| `Boolean` | `RemoveRule` | `String ruleText` | — |
| `String` | `ReportSite` | `String url, String referrer, String userAgent, Int32 browserProcessId` | — |
| `Boolean` | `SetFilteringStatus` | `String url, String browserExecutable, Boolean isEnabled, Boolean isHttpsEnabled` | — |
| `Boolean` | `SetProtectionStatus` | `Boolean isEnabled, Int32? browserPid` | — |
| `Boolean` | `UpdateApp` | — | — |

**`IUiApplicationApiFacade` (`149 / 156` In-Scope — `7` auth/licensing/telemetry RPCs excluded in Section 8):**
| Return | Method | Parameters | Faults |
|---|---|---|---|
| `Void` | `AddApplication` | `String appPath, Boolean isUserAdded` | — |
| `DomainsState` | `AddOrUpdateDomains` | `DomainsList domainsList, UInt32 currentPage, DomainsListType domainsListType` | — |
| `Void` | `AddUserFilterRules` | `List<...> rules, Int32 userFilterId, FilterSubscriptionType filterType` | — |
| `Void` | `BeginUpdate` | — | — |
| `Void` | `ChangeAccess` | `Boolean value` | — |
| `Boolean` | `CheckAccess` | `String password` | — |
| `List<...>` | `CheckForFilterSubscriptionsUpdate` | `Boolean forced` | — |
| `Void` | `CheckForUpdate` | — | — |
| `List<...>` | `CheckForUserscriptsUpdates` | — | — |
| `Boolean` | `CheckIfAdvancedSettingsCanBreakApplicationsCompatibility` | `List<...> advancedSettings` | — |
| `Boolean` | `CheckProxyConfiguration` | — | — |
| `Void` | `ClearLogRecordsDataCache` | — | — |
| `Void` | `ClearStatistics` | — | — |
| `Void` | `ClearUserFilterRules` | `Int32 userFilterId, FilterSubscriptionType filterType` | — |
| `DomainsList` | `ComplementExclusions` | `DomainsList domains, DomainsListType domainsListType` | — |
| `Boolean` | `CreateAgentDump` | `String minidumpPath` | — |
| `String` | `CreateExportUrlForShareSettings` | — | — |
| `DomainsState` | `DeleteDomains` | `DomainsList domainsList, UInt32 currentPage, DomainsListType domainsListType` | — |
| `Void` | `DisableFilterRules` | `Int32 filterId, List<...> rulesIds, FilterSubscriptionType filterType` | — |
| `Void` | `EnableFilterRules` | `Int32 filterId, List<...> rulesIds, FilterSubscriptionType filterType` | — |
| `Void` | `ExportDomainsList` | `String path, DomainsListType domainsListType` | — |
| `Void` | `ExportSettings` | `String exportPath` | — |
| `Void` | `ExportUserFilter` | `String filePath, Int32 userFilterId, FilterSubscriptionType filterType` | — |
| `BrowsersList` | `GetActualBrowsersList` | `List<...> browsersApplications` | — |
| `List<...>` | `GetAllFilterSubscriptions` | — | — |
| `List<...>` | `GetAllWindowsUsers` | — | — |
| `AnnoyancesSettings` | `GetAnnoyancesSettings` | — | — |
| `String` | `GetApplicationId` | — | — |
| `List<...>` | `GetApplications` | — | — |
| `ProtectionState` | `GetApplicationState` | — | — |
| `List<...>` | `GetBrowsersApplications` | — | — |
| `Statistics` | `GetCommonStatistic` | `Period period` | — |
| `String` | `GetCoreVersions` | — | — |
| `ExtensionManifest` | `GetDefaultBrowserManifest` | `String clientDefaultBrowser` | — |
| `List<...>` | `GetDnsFeatures` | — | — |
| `List<...>` | `GetDnsProviders` | — | — |
| `DnsSettings` | `GetDnsSettings` | — | — |
| `Statistics` | `GetDnsStatistics` | `Period period` | — |
| `DomainsList` | `GetDomainsList` | `DomainsListType domainsListType` | — |
| `DomainsState` | `GetDomainsState` | `UInt32 page, String searchQuery, DomainsListType domainsListType` | — |
| `List<...>` | `GetFilterRulesAsStrings` | `List<...> filterIds, FilterSubscriptionType filterType` | — |
| `FilterLanguageGroup[]` | `GetFiltersLanguageGroups` | — | — |
| `List<...>` | `GetFilterSubscriptionGroups` | — | — |
| `FilterSubscriptionRules` | `GetFilterSubscriptionRules` | `Int32 filterId, FilterSubscriptionType filterType` | — |
| `List<...>` | `GetFilterUserConsentItems` | — | — |
| `GeneralSettings` | `GetGeneralSettings` | — | — |
| `GeneralTrackingProtectionSettings` | `GetGeneralTrackingProtectionSettings` | — | — |
| `String` | `GetGeneratedRule` | `String ruleTemplateString, RuleGenerationOptions ruleGenerationOptions` | — |
| `GeneratedRuleTemplates` | `GetGeneratedRuleTemplates` | `UInt64 requestId, Guid requestArgId, ContentType contentType` | — |
| `List<...>` | `GetHttpsFilteredApplications` | — | — |
| `InstalledApplication` | `GetInstalledApplication` | `String path` | — |
| `List<...>` | `GetInstalledApplications` | — | — |
| `List<...>` | `GetInstalledFilterSubscriptions` | `Boolean? isEnabled, FilterSubscriptionType[] types` | — |
| `LibrariesVersions` | `GetLibsVersions` | — | — |
| `NetworkSettings` | `GetNetworkSettings` | — | — |
| `List<...>` | `GetNonDefaultUserscripts` | — | — |
| `Byte[]` | `GetOriginalCertificateData` | `UInt64 connectionId` | — |
| `ProtectionSettings` | `GetProtectionSettings` | — | — |
| `ProtectionStateInfo` | `GetProtectionState` | — | — |
| `StatisticsSettings` | `GetProtoStatisticsSettings` | — | — |
| `PushNotification` | `GetPushNotificationToShow` | — | — |
| `RateUsInfo` | `GetRateUsInfo` | — | — |
| `String` | `GetReportUrl` | — | — |
| `List<...>` | `GetRoutedApplications` | — | — |
| `Statistics` | `GetStatisticForApplication` | `String applicationUid, Period period` | — |
| `Statistics` | `GetStatisticForCompany` | `String companyUid, Period period` | — |
| `Statistics` | `GetStatisticForDomain` | `String domainName, Period period` | — |
| `Statistics` | `GetStatisticForMultiApplication` | `String multiApplicationUid, Period period` | — |
| `Statistics` | `GetStatisticForSubDomain` | `String subdomainName, Period period` | — |
| `StatisticsSettings` | `GetStatisticsSettings` | — | — |
| `FilterSubscriptionMetaSet` | `GetSubscriptionsMetaSet` | `String path` | — |
| `TrackingProtectionDefaults` | `GetTrackingProtectionDefaults` | — | — |
| `TrackingProtectionSettingsPreset` | `GetTrackingProtectionSettingsCustomPreset` | — | — |
| `UpdateInfo` | `GetUpdateInfo` | — | — |
| `String` | `GetUserscriptCode` | `String userscriptName, Boolean thrownIfNotExist` | — |
| `String` | `GetUserscriptGmProperties` | `String userscriptName` | — |
| `UserscriptMeta` | `GetUserscriptMeta` | `String path` | `UserscriptDownloadFault` |
| `UserscriptMeta` | `GetUserscriptMetaFromSource` | `String path, String source, Boolean downloadResources` | `UserscriptDownloadFault` |
| `List<...>` | `GetUserscripts` | `Boolean includeContent` | — |
| `UserscriptSettings` | `GetUserscriptSettings` | — | — |
| `WindowsAdvancedSettings` | `GetWindowsAdvancedSettings` | — | — |
| `WizardSettings` | `GetWizardSettings` | — | — |
| `DomainsList` | `ImportDomainsList` | `String path, DomainsListType domainsListType` | — |
| `Void` | `ImportSettings` | `String importPath` | — |
| `Void` | `ImportUserFilter` | `String filePath, Int32 userFilterId, FilterSubscriptionType filterType` | — |
| `Void` | `InstallCustomFilter` | `FilterSubscriptionMetaSet subscriptionMetaSet, FilterSubscriptionType type` | — |
| `Void` | `InstallCustomUserFilter` | `String filterName, String filterDescription, FilterSubscriptionType type` | — |
| `Void` | `InstallFiltersByLanguagesCodes` | `List<...> languageCodes` | — |
| `Void` | `InstallFilterSubscription` | `List<...> filterIds, FilterSubscriptionType type, Boolean isUserConsentNecessary` | — |
| `UserscriptInfo` | `InstallUserscriptFromMeta` | `UserscriptMeta userscriptMeta` | — |
| `Void` | `InvokeDevNativeCrash` | — | — |
| `Boolean` | `IsDomainExists` | `String domain, DomainsListType domainsListType` | — |
| `Boolean` | `IsFilterEnabled` | `Int32 filterId, FilterSubscriptionType filterType` | — |
| `Boolean` | `IsFilterInstalled` | `Int32 filterId, FilterSubscriptionType filterType` | — |
| `Boolean` | `IsFilterUnknownAppsByDefault` | — | — |
| `Void` | `NotifyUpgradeReceived` | — | — |
| `EntireConfiguration` | `ParseSettingUrl` | `String userConfigurationUrl` | — |
| `EntityUpdateStatus` | `PerformCrliteUpdate` | — | — |
| `EntityUpdateStatus` | `PerformSafebrowsingUpdate` | — | — |
| `List<...>` | `ProcessPostApplyRules` | `List<...> queryRecords, String ruleText` | — |
| `Void` | `ReinstallSslCertificate` | — | — |
| `Void` | `ReinstallUserscript` | `String name` | — |
| `Void` | `ReloadMetaData` | — | — |
| `Void` | `RemoveApplication` | `String appUid` | — |
| `Void` | `RemoveCrashReports` | — | — |
| `Void` | `RemoveFilterSubscription` | `Int32 filterId, FilterSubscriptionType type` | — |
| `Void` | `RemoveUserFilterRules` | `List<...> ruleIds, Int32 userFilterId, FilterSubscriptionType filterType` | — |
| `Void` | `RemoveUserscript` | `String name` | — |
| `Void` | `ResetAdvancedSettingsToDefaults` | — | — |
| `Void` | `ResetAllAppsToDefaults` | `ApplicationFilteringStatus resetOptions` | — |
| `Void` | `ResetAppToDefaults` | `String appUid` | — |
| `Void` | `ResetRuleGenerationState` | — | — |
| `Void` | `ResetSettingsToDefaults` | — | — |
| `Void` | `ResetTrackingProtectionSettingsCustomPresetToLevel` | `TrackingSettingsLevel trackingSettingsLevel` | — |
| `Void` | `ResetUserscriptsToDefaults` | — | — |
| `Void` | `SaveAnnoyancesSettings` | `AnnoyancesSettings annoyancesSettings` | — |
| `Void` | `SaveDnsSettings` | `DnsSettings dnsSettings` | — |
| `Void` | `SaveDomainsList` | `DomainsList domainsList, DomainsListType domainsListType` | — |
| `Void` | `SaveGeneralSettings` | `GeneralSettings generalSettings` | — |
| `Void` | `SaveGeneralTrackingProtectionSettings` | `GeneralTrackingProtectionSettings generalTrackingProtectionSettings` | — |
| `Void` | `SaveNetworkSettings` | `NetworkSettings networkSettings` | — |
| `Void` | `SaveProtectionSettings` | `ProtectionSettings protectionSettings` | — |
| `Void` | `SaveTrackingProtectionSettingsPreset` | `TrackingProtectionSettingsPreset trackingProtectionSettingsPreset` | — |
| `Void` | `SaveUserRules` | `FilterSubscriptionRules filterSubscriptionRules` | — |
| `Void` | `SaveUserscriptSettings` | `UserscriptSettings userscriptSettings` | — |
| `Void` | `SaveWindowsAdvancedSettings` | `WindowsAdvancedSettings advancedSettings` | — |
| `Void` | `SaveWizardSettings` | `WizardSettings wizardSettings` | — |
| `Void` | `SetApplicationFilteringStatus` | `String appUid, ApplicationFilteringStatus filteringStatus` | — |
| `Void` | `SetApplicationStartupParameters` | — | — |
| `Void` | `SetFilterAllStatus` | `Boolean filterTraffic, Boolean ignoreFilterProblem` | — |
| `Void` | `SetFilteringLogStatus` | `Boolean status` | — |
| `Void` | `SetFilterUnknownAppsByDefault` | `Boolean value` | — |
| `Void` | `SetFilterUserConsent` | `List<...> filterUserConsentItems` | — |
| `Void` | `SetProtoStatisticsSettings` | `StatisticsSettings statisticsSettings` | — |
| `Void` | `SetRateUsInfo` | `RateUsInfo rateUs` | — |
| `Void` | `SetRouteAllStatus` | `Boolean routeTraffic, Boolean ignoreRouteProblem` | — |
| `Void` | `SetStatisticsSettings` | `StatisticsSettings statisticsSettings` | — |
| `Void` | `SetUpdateInfo` | `UpdateInfo updateInfo` | — |
| `Void` | `SetUserscriptStatus` | `String userscriptName, Boolean isEnabled` | — |
| `Void` | `SignAllFilterData` | — | — |
| `Void` | `StartProtection` | — | — |
| `Void` | `StopProtection` | — | — |
| `Boolean` | `TestDnsServerAvailability` | `DnsServerExt dnsServer` | — |
| `Void` | `UpdateFilterSubscriptionState` | `List<...> filtersIds, Boolean enabled, Boolean? trusted, Boolean installIfMissing, FilterSubscriptionType type` | — |
| `Void` | `UpdateUserFilterRuleText` | `Int64 ruleId, String newRuleText, Int32 userFilterId, FilterSubscriptionType filterType` | — |
| `Void` | `UpdateUserscriptCode` | `String userscriptName, String newContent` | — |
| `Void` | `UpdateUserscriptGmProperties` | `String userscriptName, String sGmProperties` | — |
| `List<...>` | `UpdateUserscripts` | — | — |
| `Boolean` | `ValidateDnsServerUpstreams` | `DnsServerExt dnsServer` | — |

#### B. `ClientIdentity` (`AdGuard.Utils.Ipc.ClientIdentity`)
`Id: string`, `Sid: string`, `AppDataFolderPath: string`, `LocalAppDataFolderPath: string`, `TypeName: string`, `ProcessId: int32`.

#### C. `Adguard.Ipc.Events` Push Message Catalog (`63` Verified Types: `3` Routing Bases + `60` Concrete Events)
- **Routing Marker Bases (`3`):** `ServiceToHostMessage : ServiceMessage`, `ServiceToUIMessage : ServiceMessage`, `ServiceToTrayMessage : ServiceToUIMessage`.
- **Concrete Events (`60` — `Name : Base { Properties }`):**
  - `ForcedFilteringStartMessage : ServiceMessage {}`
  - `ForcedFilteringStopMessage : ServiceMessage { IgnoreClients: Boolean }`
  - `ServiceAccessChangedMessage : ServiceToHostMessage { ProcessId: Int32 }`
  - `ServiceAdvancedSettingsChangedMessage : ServiceMessage {}`
  - `ServiceAdvancedSettingsErrorMessage : ServiceMessage {}`
  - `ServiceAnnoyancesSettingsChangedMessage : ServiceMessage {}`
  - `ServiceApplicationsChangedMessage : ServiceToUIMessage {}`
  - `ServiceApplicationStateChangedMessage : SciterMapMessage<T> {}`
  - `ServiceAutomaticUpdateFilterMessage : ServiceMessage { UpdatedFilters: List<T> }`
  - `ServiceAutomaticUpdateUserScriptMessage : ServiceMessage { UpdatedUserScripts: List<T> }`
  - `ServiceBrowserApiFilterRuleChangedMessage : ServiceMessage { OldRuleText: String, NewRuleText: String, FilteringStatusChangedDomain: String, UrlForRemovingRules: String }`
  - `ServiceBrowserApiNotAuthorizedMessage : ServiceMessage {}`
  - `ServiceBrowserExtensionChangedMessage : ServiceMessage {}`
  - `ServiceBrowsersChangedMessage : ServiceToUIMessage {}`
  - `ServiceClientCrashInvokedMessage : ServiceMessage {}`
  - `ServiceDatabaseCreateSuccessMessage : ServiceToUIMessage {}`
  - `ServiceDebugDriversMessage : ServiceToUIMessage {}`
  - `ServiceDnsFilteringStateChangedByWifiExclusionsMessage : ServiceMessage { DnsWasDisabledByWifiExclusions: Boolean }`
  - `ServiceDnsProxyInitializationFailedMessage : ServiceToTrayMessage {}`
  - `ServiceDnsSettingsChangedMessage : ServiceToUIMessage {}`
  - `ServiceDomainsListChangedMessage : ServiceMessage { DomainsListType: DomainsListType }`
  - `ServiceDriverFailedMessage : ServiceToTrayMessage {}`
  - `ServiceEnableDnsModuleAndSelectDefaultServerMessage : ServiceToUIMessage { ServerName: String, ServerType: DnsServerType }`
  - `ServiceErrorMessage : ServiceToUIMessage { ErrorCode: ErrorCode }`
  - `ServiceEvCertificateIgnoredMessage : ServiceMessage { Domain: String }`
  - `ServiceFilteredApplicationEnabledMessage : ServiceToUIMessage { FilteredApplicationName: String }`
  - `ServiceFilterLanguageGroupsChangedMessage : ServiceToUIMessage {}`
  - `ServiceFilterRuleChangedMessage : ServiceToUIMessage { FilterSubscriptionType: FilterSubscriptionType }`
  - `ServiceFiltersChangedMessage : ServiceMessage {}`
  - `ServiceGeneralSettingsChangedMessage : ServiceMessage {}`
  - `ServiceHttpsFilteringStatusChangedMessage : ServiceMessage { Domain: String, IsEnabled: Boolean }`
  - `ServiceIntegrityCheckFailedMessage : ServiceToUIMessage {}`
  - `ServiceLanguageSpecificFilterEnabledMessage : ServiceMessage { DetectedFilterSubscriptions: List<T> }`
  - `ServiceLicenseInfoChangedMessage : SciterMapMessage<T> { NewLicenseInfo: LicenseInfo }` *(out-of-scope)*
  - `ServiceNetworkSettingsChangedMessage : ServiceMessage {}`
  - `ServiceNewFilteringLogRecordMessage : ServiceMessage { NewRecord: LogRecord }`
  - `ServiceOpenAboutTabMessage : ServiceMessage {}`
  - `ServiceOpenFilteringLogMessage : ServiceMessage {}`
  - `ServiceOpenSettingsMessage : ServiceMessage {}`
  - `ServiceProtectionSettingsChangedMessage : ServiceToUIMessage {}`
  - `ServiceSendWebsiteReportMessage : ServiceMessage { ReportUrl: String, UserAgent: String }`
  - `ServiceSettingsCanBreakApplicationsCompatibilityMessage : ServiceToUIMessage {}`
  - `ServiceSettingsReloadMessage : ServiceMessage {}`
  - `ServiceSettingsResetToDefaultMessage : ServiceMessage {}`
  - `ServiceSettingsUpgradeFailedMessage : ServiceToUIMessage {}`
  - `ServiceShowRateUsDialogMessage : ServiceToUIMessage {}`
  - `ServiceSocksProxyExceptionOccurredMessage : ServiceToUIMessage {}`
  - `ServiceStatisticsSettingsChangedMessage : ServiceToUIMessage {}`
  - `ServiceStoppedMessage : ServiceMessage {}`
  - `ServiceSystemDnsServerChangedMessage : ServiceMessage {}`
  - `ServiceTrackingProtectionPresetChangedMessage : ServiceToUIMessage {}`
  - `ServiceUnknownCertificateDetectedMessage : ServiceMessage { Domain: String, App: String }`
  - `ServiceUnsafeRequestBlockedMessage : ServiceMessage { RequestUrl: String, SafebrowsingHit: Boolean }`
  - `ServiceUpdateChannelChangedMessage : ServiceMessage {}`
  - `ServiceUpdateSuccessMessage : ServiceToUIMessage { ReleaseNotesUrl: String, IsWhatsNewWindowNeeded: Boolean, IsWfpDriverEnabled: Boolean, IsRebootRequiredByInstaller: Boolean, PreviousVersion: String }`
  - `ServiceUpgradeFailedMessage : ServiceMessage { UpdateVersion: String }`
  - `ServiceUserAuthStateChangedMessage : ServiceToUIMessage {}` *(out-of-scope)*
  - `ServiceUserscriptsChangedMessage : ServiceToUIMessage {}`
  - `ServiceUserscriptsSettingsChangedMessage : ServiceToUIMessage {}`
  - `ServiceWrongProxyPortMessage : ServiceToTrayMessage { Port: Int32 }`

#### D. `LogRecord` Schema (`57` Properties, Exact CLR Types)
| Category | Fields (`Name: Type`) |
|---|---|
| Identity & Routing (`16`) | `RequestArgId: Guid`, `ConnectionId: UInt64`, `RequestId: UInt64`, `ProcessId: UInt64`, `Url: String`, `AppPath: String`, `Host: String`, `Method: String`, `ProtocolType: String`, `Type: ContentType`, `IsThirdParty: Boolean`, `IsProxyClientPath: Boolean`, `IsOutboundProxyUsed: Boolean`, `RemoteIpAddress: String`, `StatusCode: Int32`, `StatusDescription: String` |
| Timing & Size (`5`) | `Time: DateTime`, `StartProcessRequestTime: DateTime`, `ProcessRequestElapsedMs: Int32`, `RequestSizeBytes: Int32`, `ResponseSizeBytes: Int32` |
| Filtering Outcome (`7`) | `LogRecordType: LogRecordType`, `BlockType: LogRecordBlockType`, `Rule: String`, `Source: String`, `FiredFilterId: Int32`, `Language: String`, `AppliedStealthModeOptions: StealthModeOption` |
| Fired Rules Lists (`16`) | `FiredContentRules: List<LogContentRule>`, `FiredCookieRules: List<LogCookieRule>`, `FiredReplaceRules: List<LogRule>`, `FiredCspRules: List<LogRule>`, `FiredStealthRules: List<LogRule>`, `FiredRemoveParamRules: List<LogRule>`, `FiredRemoveHeaderRules: List<LogRule>`, `FiredJsonPruneRules: List<LogRule>`, `FiredHlsRules: List<LogRule>`, `FiredBadFilterRules: List<LogRule>`, `FiredUrlTransformRules: List<LogRule>`, `FiredXmlPruneRules: List<LogRule>`, `FiredBasicContentRules: List<LogRule>`, `FiredReferrerPolicyRules: List<LogRule>`, `FiredExtensionRules: List<LogRule>`, `FiredPermissionsRules: List<LogRule>` |
| Headers (`2`) | `RequestHeaders: Dictionary<String, String>`, `ResponseHeaders: Dictionary<String, String>` |
| DNS (`5`) | `DnsAnswer: String`, `DnsUpstream: String`, `DnsType: String`, `DnsStatus: String`, `IsFromCache: Boolean` |
| TLS (`6`) | `IsHttpsFilteringEnabled: Boolean`, `CertificateIssuer: String`, `TlsVersion: String`, `EncryptedClientHelloEnabled: Boolean`, `Cipher: String`, `HasTlsInfo: Boolean` |

*(Count check: `16 + 5 + 7 + 16 + 2 + 5 + 6 = 57`.)*

### 3. Control Flow, State Machine & Diagrams

```mermaid
sequenceDiagram
    participant UI as Client (UI / ExtensionHost)
    participant Pipe as WCF Named Pipe (AdguardApiEndpoint)
    participant Wrap as ApplicationApiServerWithWrappedExceptions
    participant Svc as ICommunicationService

    UI->>Pipe: Connect(ClientIdentity) [header: ClientId]
    Pipe->>Wrap: FaultExceptionWrapper -> Connect()
    Wrap->>Svc: Register per-client queue + open Global\AdguardSMExchange_{ClientId}
    Svc-->>UI: Connected
    loop Background Push-Pull
        Svc->>Svc: Publish(ServiceMessage) -> enqueue by TargetClientTypeName
        Svc->>UI: Signal EventWaitHandle (Global\AdguardSMExchange_{ClientId})
        UI->>Pipe: GetApplicationMessages() [header: ClientId]
        Pipe-->>UI: List<ServiceMessage> (NetDataContractSerializer)
    end
    UI->>Pipe: Disconnect(isWantStopFiltering, leaveServiceRunning)
    Pipe->>Svc: Drop queue & close mutex/wait handle
```

```text
function publish_service_message(msg):
    lock(clients_lock):
        for client in connected_clients:
            if msg is ServiceToHostMessage and not client.is_host(): continue
            if msg is ServiceToUIMessage   and not client.is_ui():   continue
            if msg is ServiceToTrayMessage and not client.is_tray(): continue
            client.queue.enqueue(msg)
            client.wait_handle.set()                   // Global\AdguardSMExchange_{client.id}

function get_application_messages(client_id):
    lock(clients_lock):
        client = connected_clients[client_id]
        batch = client.queue.drain_all()
        client.wait_handle.reset()
        return batch                                   // NetDataContractSerializer preserves subtype
```

### 4. Edge Cases, Workarounds & Failure Modes

| Condition / Failure | Observed Handling / Fallback | Impact if Omitted |
|---|---|---|
| Unhandled exception in service RPC | `FaultExceptionHelper` wraps into typed WCF `FaultException` | Faulted WCF pipe kills all subsequent UI calls |
| Duplex WCF callback across SYSTEM/User boundary | Replaced by `Global\AdguardSMExchange_{0}` pull-on-signal loop | Broken callbacks / hangs under UAC |
| Polymorphic `ServiceMessage` subtypes | `NetDataContractFormatAttribute` preserves CLR type identity | Deserialization failure on event subtypes |

### 5. Clean-Room Open-Source Design Spec
- Replace WCF + `NetDataContractSerializer` with **gRPC (`proto3`) over Windows Named Pipes** (`LocalSystem` + authenticated user DACL), split into `ControlService` and least-privilege `ExtensionHostService`, and replace the `EventWaitHandle` pull loop with a **server-streaming `SubscribeEvents` RPC** backed by bounded `DropOldest` queues.

### 6. Verification Test Vectors & Acceptance Criteria

| Test Vector | Input | Expected Output |
|---|---|---|
| Client registration | `Connect(ClientIdentity { Id="ui-1", TypeName="UI" })` | Creates queue & wait handle; subsequent `ServiceToUIMessage` signals handle |
| Role filtering | Publish `ServiceAccessChangedMessage` (`ServiceToHostMessage`) | Delivered only to Host clients, NOT UI clients |
| Fault preservation | `GetUserscriptMeta("http://invalid")` | Returns `FaultException<UserscriptDownloadFault>`; pipe stays open |
| Clean disconnect | `Disconnect(false, true)` | Client queue removed; service keeps filtering |

### 7. UI / AI Studio Contract
- Exposes all 149 in-scope UI RPCs, `60` concrete push events (`Service*Message`), and the `57`-field `LogRecord` stream schema.

### 8. Open Questions, Known Gaps & Hand-Off Notes
- **`UNVERIFIED`:** Secondary mutex names and exact SDDL/SACL strings inside SmartAssembly-obfuscated `AdGuard.Utils.dll!IpcUtils` (`vBA3SrMLWi`, `uXf3e0fVxk`, `NXe3KnGeQm`) and `ServiceSecurityUtils` (`IiuIYGg8VM`, `vFqIsZJlKm`, `dpVIPVEw9w`, `uouIup9Lp3`, `HrII5xrnp3`, `pxbImAHSZU`).
- **Excluded Out-of-Scope RPCs (`8`):** `IHostApplicationApiFacade.GetLicenseInfo`; `IUiApplicationApiFacade.{CheckLicenseStatus, EnterLicenseKey, GetLicenseInfo, ResetLicense, SendTelemetryEvent, GetUserAuthState, GetAffiliateId}`. (`3 + 16 + 149 + 8 = 176`.)

---

## Micro-Phase `2.3` — Windows Telemetry/Tracking/Recall Registry Blocker
- **Status:** `[x] Verified` | **Depth:** `Spec Ready`
- **Targets:** `Adguard.Service.dll` (`sha256: 8af2904c6aad7723...`), `Adguard.Commons.dll` (`sha256: d3cc36e959483485...`), `Adguard.Service.Models.dll`

### 1. Observed Anchors & Symbol Map

| CLR Type / Method | Assembly | Purpose | Verification Source |
|---|---|---|---|
| `Adguard.Service.Settings.WindowsTrackingBlockingService` (`0x020000fd`, 17 methods) | `Adguard.Service.dll` | Diff-driven registry/service blocker under `Monitor` lock | IL / reflection |
| `Adguard.Service.Settings.RegistrySnapshotService` / `RegistrySnapshotStoreService` | `Adguard.Service.dll` | First-write baseline capture & restore via `IPreferencesService` (`"{0}-{1}"`) | IL / reflection |
| `Adguard.Global.Model.Settings.StealthModeSettings` (`0x02000060`) | `Adguard.Service.Models.dll` | 5 Windows tracking toggles (`DisableWindowsTelemetry`, `TurnOffAdvertisingId`, `DisableWindowsDefender`, `DisableWAPPushMessageRoutingService`, `DisableWindowsRecall`) | Reflection |
| `Adguard.Global.Model.WindowsRegistry.RegistryValueSnapshot` | `Adguard.Service.Models.dll` | Snapshot DTO `{ Id, KeyPath, PropertyName, PropertyValue }` | Reflection |

### 2. Byte-Level Data Structures, Enums & Wire/IPC Contracts

#### A. Complete Registry & Service Target Table (`8` HKLM Keys)
| Toggle Property | Hive & Registry Path | Value Name | Type | Blocked Value | Restore / Nominal Value | Create If Missing? | Service / Side Effect |
|---|---|---|---|---:|---:|---|---|
| `DisableWindowsTelemetry` | `HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection` | `AllowTelemetry` | `REG_DWORD` | `0` | Snapshot (or delete if `null`) | `true` | — |
| `DisableWindowsTelemetry` | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection` | `AllowTelemetry` | `REG_DWORD` | `0` | Snapshot | `true` | — |
| `DisableWindowsTelemetry` | `HKLM\SYSTEM\CurrentControlSet\Services\DiagTrack` | `Start` | `REG_DWORD` | `4` (`DISABLED`) | `2` (`AUTO`) / Snapshot | `true` | `sc query DiagTrack \| find "RUNNING"` → `sc stop/start DiagTrack` |
| `TurnOffAdvertisingId` | `HKLM\SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo` | `DisabledByGroupPolicy` | `REG_DWORD` | `1` | Snapshot | `true` | — |
| `DisableWindowsDefender` | `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet` | `SubmitSamplesConsent` | `REG_DWORD` | `2` (`Never send`) | Snapshot | `true` | — |
| `DisableWAPPushMessageRoutingService` | `HKLM\SYSTEM\CurrentControlSet\Services\dmwappushservice` | `Start` | `REG_DWORD` | `4` (`DISABLED`) | `3` (`MANUAL`) / Snapshot | `false` | `sc query/stop/start dmwappushservice`; truncates AutoLogger `.etl` |
| `DisableWAPPushMessageRoutingService` | `HKLM\SYSTEM\CurrentControlSet\Services\dmwappushsvc` | `Start` | `REG_DWORD` | `4` (`DISABLED`) | `2` (`AUTO`) / Snapshot | `false` | Legacy alias — modified only if key exists |
| `DisableWindowsRecall` | `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsAI` | `AllowRecallEnablement` | `REG_DWORD` | `0` | `1` / Snapshot | `true` | — |

- **AutoLogger ETL Truncation:** Reads `FileName` (`REG_EXPAND_SZ`/`REG_SZ`) under `HKLM\SYSTEM\CurrentControlSet\Control\WMI\Autologger\AutoLogger-Diagtrack-Listener`, expands env vars, and overwrites with `string.Empty` if `File.Exists`.
- **Snapshot Key Schema (`IPreferencesService`):** `Id = "{KeyPath}-{PropertyName}"`, `KeyPath: string`, `PropertyName: string`, `PropertyValue: object` (`null` = value did not originally exist).

### 3. Control Flow, State Machine & Diagrams

```mermaid
flowchart TD
    A["ApplyWindowsTrackingSettings(prev, next)"] --> B{"Lock + diff check across 5 toggles"}
    B -- Unchanged --> Z["Return"]
    B -- Changed to true --> C["TryCaptureSnapshot(keyPath, valueName) (first-write only)"]
    C --> D{"createKeyIfMissing OR key exists?"}
    D -- Yes --> E["SetValueIfNeeded(blockVal)"]
    D -- No --> F["Skip absent legacy key"]
    E --> G{"Has service or ETL action?"}
    G -- Yes --> H["sc query | find RUNNING -> sc stop; truncate .etl"]
    B -- Changed to false --> I["TryRestoreFromSnapshot(keyPath, valueName)"]
    I --> J{"Snapshot PropertyValue == null?"}
    J -- Yes --> K["DeleteValueIfNeeded"]
    J -- No --> L["Write back REG_DWORD (int.TryParse) or original type + delete snapshot"]
    L --> M["sc start if stopped"]
```

```text
function apply_registry_policy(toggle_on, key_path, value_name, blocked_val, create_if_missing, svc_name):
    snap_id = key_path + "-" + value_name
    if toggle_on:
        if not snapshot_exists(snap_id):
            orig = reg_read_value_or_null(HKLM, key_path, value_name)
            snapshot_save(snap_id, key_path, value_name, orig)   // first-write wins
        if create_if_missing or reg_key_exists(HKLM, key_path):
            reg_set_dword_if_different(HKLM, key_path, value_name, blocked_val)
        if svc_name != null and sc_is_running(svc_name):
            sc_stop(svc_name)
    else:
        snap = snapshot_load(snap_id)
        if snap != null:
            if snap.value == null:
                reg_delete_value_if_exists(HKLM, key_path, value_name)
            else:
                reg_write_value(HKLM, key_path, value_name, snap.value)
            snapshot_delete(snap_id)
        if svc_name != null and not sc_is_running(svc_name):
            sc_start(svc_name)
```

### 4. Edge Cases, Workarounds & Failure Modes

| Condition / Failure | Observed Handling / Fallback | Impact if Omitted |
|---|---|---|
| Toggle enabled twice in a row | Snapshot written only if absent (`TryCaptureSnapshot`) | Overwrites true OS baseline with blocked value |
| Windows 10/11 Home/Pro `AllowTelemetry = 0` | OS silently clamps to level `1` (`Basic`) | Misleads users if UI claims zero telemetry |
| Active ETW lock on `AutoLogger-Diagtrack-Listener.etl` | `WriteQuietly` swallows IO lock errors | Unhandled exception aborts remaining toggles |
| Tamper Protection blocks Defender `Spynet` key | Must be handled without failing other 4 toggles | Entire Stealth Mode apply fails |
| Non-English Windows locale | `sc query \| find "RUNNING"` works only because `sc` state string `"RUNNING"` is English | Fragile compared to native Win32 SCM API |

### 5. Clean-Room Open-Source Design Spec
- Replace `cmd.exe /c sc ...` with direct Win32 SCM APIs (`OpenSCManagerW`, `ChangeServiceConfigW`, `ControlService`, `StartServiceW`), stop ETW trace via `ControlTraceW(..., EVENT_TRACE_CONTROL_STOP)` before truncating `.etl`, store snapshots in SQLite/JSON with `INSERT OR IGNORE`, and auto-restore all snapshots on `--uninstall`.

### 6. Verification Test Vectors & Acceptance Criteria

| Test Vector | Input | Expected Output |
|---|---|---|
| Enable telemetry block (absent key) | `AllowTelemetry` absent → toggle ON → toggle OFF | Snapshot stores `null`; ON writes `REG_DWORD 0`; OFF deletes value and snapshot |
| Enable telemetry block (pre-existing `3`) | `AllowTelemetry = 3` → toggle ON → toggle ON → toggle OFF | Second ON preserves baseline `3`; OFF restores `3` |
| Legacy `dmwappushsvc` absent | Key missing on Win11 → toggle ON | Skipped cleanly (`createKeyIfMissing = false`) |

### 7. UI / AI Studio Contract
- **Config Keys (all `bool`, default `false`):** `disableWindowsTelemetry`, `turnOffAdvertisingId`, `disableWindowsDefender` *(show cloud-protection warning)*, `disableWapPushService`, `disableWindowsRecall`.

### 8. Open Questions, Known Gaps & Hand-Off Notes
- None for core logic — all 8 HKLM keys, values, snapshot format, and AutoLogger path are directly verified.

---

## Micro-Phase `2.4` — URI Schemes (`adguard:`), Maintenance CLI, Updater & App/Store Resolution
- **Status:** `[x] Verified` | **Depth:** `Spec Ready`
- **Targets:** `Adguard.Tools.exe` (`sha256: 3ba41b27f1cfb83e...`), `AdGuard.Updater.dll` (`sha256: af06034ef2027c45...`), `AdGuard.Launcher.exe` (`sha256: efd41c21d4a8506d...`), `Adguard.Service.dll` (`sha256: 8af2904c6aad7723...`), `Adguard.Commons.dll` (`sha256: d3cc36e959483485...`)

### 1. Observed Anchors & Symbol Map

| CLR Type / Method | Assembly | Purpose | Verification Source |
|---|---|---|---|
| `Adguard.Service.Helper.UriSchemeRegistrationService` | `Adguard.Service.dll` | Registers `adguard:` and `sdns:` URI schemes pointing to `AdGuard.Launcher.exe` | Reflection |
| `Adguard.Launcher.Program` / `WindowHandleSharing` / `WindowsNativeUtils+COPYDATASTRUCT` | `AdGuard.Launcher.exe` | Single-instance MMF HWND reader + `WM_COPYDATA` command forwarder | Reflection |
| `Adguard.Commons.ToolsConstants` | `Adguard.Commons.dll` | Exact CLI flags, extension host name, and `CMD_EXECUTE_COMMAND_TIMEOUT = 300000` ms | Reflection |
| `Adguard.Service.Helper.WindowsStoreAppHelper.NormalizePath` | `Adguard.Service.dll` | Collapses versioned `WindowsApps` package paths via regex | IL / reflection |
| `Adguard.Service.Helper.SystemProxyResolver` | `Adguard.Service.dll` | Reads active interactive user's `HKEY_USERS\<SID>\...\Internet Settings` | IL / reflection |
| `AdGuard.Updater.{UpdateService, UpdateInfo, UpdateState, UpdateErrorType}` | `AdGuard.Updater.dll` | Update state machine (`0..7`) & installer launcher | Reflection |

### 2. Byte-Level Data Structures, Enums & Wire/IPC Contracts

#### A. `Adguard.Tools.exe` CLI Grammar & `ToolsConstants`
| Flag (exact literal) | Arguments | Elevation | Action / Behavior |
|---|---|---|---|
| `/runService` | — | Admin | Starts `"Adguard Service"` |
| `/stopService` | — | Admin | Stops `"Adguard Service"` |
| `/uninstall` | — | Admin | Runs full service/driver uninstall teardown |
| `/removeCert` | — | Admin | Deletes `ProgramData\SSL\*.cer` from `SYSTEM` & `FIREFOX` stores |
| `/cert_old_uninstall` | `[certPath] [storeName=Root] [nssCertutilPath]` | Admin | Removes cert from specified Windows store (`AddressBook`, `AuthRoot`, `CA`, `Disallowed`, `My`, `Root`, `TrustedPeople`, `TrustedPublisher`) + NSS `certutil` |
| `/clean_runouce` *(exact shipped spelling)* | — | Admin | Calls `DriverUtils.CleanRunOnceRegistry()` |
| `/drv_cleanup_reboot` | `[wfp \| tdi]` | Admin | Schedules driver cleanup on reboot |
| `/register` / `/unregister` | *(for `Adguard.BrowserExtensionHost.exe`)* | User/Admin | Native messaging manifest `com.adguard.browser_extension_host.nm` |

- **`CMD_EXECUTE_COMMAND_TIMEOUT`:** `300000` ms (`5 min`).

#### B. `AdGuard.Launcher.exe` MMF & `WM_COPYDATA` Layout
- **MMF:** `Local\AdGuard_MainWindow_Handle_MMF`, `MMF_SIZE = 8` bytes (`Int64` HWND, LE).
- **Singleton Mutex:** `"AdguardAgent_83570542-C5F8-47BA-B854-DB660C1500BB"`.
- **`COPYDATASTRUCT` (x64, `24` B):** `[+0x00] IntPtr dwData (8B)`, `[+0x08] Int32 cbData (4B, +4B pad)`, `[+0x10] IntPtr lpData (8B)`.
- **Payloads:** No args → `"SHOW_ADGUARD_WINDOW"`; `/customProtocol <uri>` → `"CUSTOM_PROTOCOL_MESSAGE <uri>"`.

#### C. URI Schemes & Store Path Regex
- `adguard:` (`"URL:Adguard custom Protocol"`): `subscribe`, `userscript`, `add_dns_server`, `import_user_configuration` *(proprietary `license` / `oauth_*` excluded)*.
- `sdns://` (`"URL:Adguard SDNS Protocol"`): DNS stamp URI.
- **`WindowsStoreAppHelper.NormalizePath` regex:** `(.+\\WindowsApps)\\(.+)\\(.+\.exe)` → `Path.Combine(Groups[1], Groups[3])`.

#### D. `UpdateState`, `UpdateErrorType` & `UpdateInfo`
- `UpdateState`: `Idle=0`, `Checking=1`, `Available=2`, `Downloading=3`, `ReadyToUpdate=4`, `Updating=5`, `InstallerRun=6`, `Error=7`.
- `UpdateErrorType`: `Unknown=0`, `UpdateCheck=1`, `DownloadUpdate=2`, `Critical=3`.
- `UpdateInfo`: `Version: String`, `VersionTitle: String`, `UpdateUrl: String`, `UpdatePageUrl: String`, `ReleaseNotes: String`, `MoreInfoUrl: String`, `Forced: Boolean`, `Major: Boolean`, `DownloadedUpdatePath: String`, `State: UpdateState`.

### 3. Control Flow, State Machine & Diagrams

```mermaid
stateDiagram-v2
    [*] --> Idle
    Idle --> Checking : CheckForUpdate()
    Checking --> Idle : Up to date
    Checking --> Available : Newer version found
    Checking --> Error : UpdateCheck (1)
    Available --> Downloading : BeginUpdate()
    Downloading --> ReadyToUpdate : Verified installer cached
    Downloading --> Error : DownloadUpdate (2)
    ReadyToUpdate --> Updating : Launch installer
    Updating --> InstallerRun : Installer process active
    InstallerRun --> [*] : Restart / Exit
    Error --> Idle : Reset / Retry
```

```text
function launcher_main(args):
    if try_acquire_mutex("AdguardAgent_83570542-C5F8-47BA-B854-DB660C1500BB"):
        spawn_process("Adguard.exe", args)
        return
    mmf = open_mmf("Local\\AdGuard_MainWindow_Handle_MMF", size=8)
    hwnd = read_int64_le(mmf, offset=0)
    payload = (args.length >= 2 and args[0] == "/customProtocol")
        ? "CUSTOM_PROTOCOL_MESSAGE " + args[1]
        : "SHOW_ADGUARD_WINDOW"
    bytes = utf16_encode_with_nul(payload)
    cds = COPYDATASTRUCT { dwData: 0, cbData: bytes.length, lpData: ptr(bytes) }
    SendMessageW(hwnd, WM_COPYDATA, 0, &cds)

function normalize_store_app_path(path):
    return regex_replace(path, r"(.+\\WindowsApps)\\(.+)\\(.+\.exe)", "$1\\$3")
```

### 4. Edge Cases, Workarounds & Failure Modes

| Condition / Failure | Observed Handling / Fallback | Impact if Omitted |
|---|---|---|
| Microsoft Store app auto-updates version folder | Regex collapses `WindowsApps\<PkgFullName>\<App>.exe` → `WindowsApps\<App>.exe` | Per-app filtering exclusions break every Store update |
| Two different Store apps share `app.exe` | *(Limitation of stripping `Groups[2]` completely)* | Collision — OSS should keep `PackageFamilyName` |
| `FORBID_CHECK_UPDATE` / MSI policy set | Disables update check loop cleanly | Violates enterprise policy |
| `Adguard.Tools.exe` launched with typo `/clean_runonce` | Only `/clean_runouce` matches shipped `ToolsConstants` | Silent no-op if migrating |

### 5. Clean-Room Open-Source Design Spec
- Replace MMF + `WM_COPYDATA` with single-instance named pipe URI forwarding; match UWP apps via `GetPackageFamilyName` (not bare exe basename); ship `osadguard-ctl.exe` with clean flags (`--service-run`, `--service-stop`, `--cleanup-certs`, `--schedule-driver-cleanup`, `--uninstall`); fetch GitHub Releases updates verified by SHA-256 + Authenticode.

### 6. Verification Test Vectors & Acceptance Criteria

| Test Vector | Input | Expected Output |
|---|---|---|
| Store path normalize | `C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.20.0.0_x64__8wekyb3d8bbwe\wt.exe` | `C:\Program Files\WindowsApps\wt.exe` |
| Launcher forward (running) | `AdGuard.Launcher.exe /customProtocol sdns://abc` | Reads 8B HWND from MMF, sends `CUSTOM_PROTOCOL_MESSAGE sdns://abc` via `WM_COPYDATA` |
| Launcher cold start | `AdGuard.Launcher.exe` (mutex absent) | Starts `Adguard.exe` |
| Update state error | Download fails | `UpdateState = Error (7)`, `UpdateErrorType = DownloadUpdate (2)` |

### 7. UI / AI Studio Contract
- **Config Keys:** `allowCheckUpdates: bool`, `updateChannel: "Release" | "Beta" | "Nightly"`.
- **UI States:** `UpdateState (0..7)`, `UpdateInfo` modal banner, URI import confirmation prompts (`subscribe`, `userscript`, `add_dns_server`).

### 8. Open Questions, Known Gaps & Hand-Off Notes
- **`UNVERIFIED`:** Exact integer process exit codes returned by `Adguard.Tools.exe` for each subcommand (obfuscated `ToolsActionResolverBase` wrapper). Note `ToolsConstants.TOOLS_EXECUTABLE_PATH` resolves dynamically from `AppDomain.CurrentDomain.BaseDirectory` at runtime (reflection outside app dir showed PowerShell's base path). Proprietary `adguard:license`, `adguard:oauth_*`, and `BackendUrl` remain excluded. **Track 2 (`2.1`–`2.4`) upgraded to 10/10 spec standard.**

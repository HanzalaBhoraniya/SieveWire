import {
  AnnoyancesSettings,
  AntiDpiConfiguration,
  AppInfoEntry,
  CommonStatistics,
  DetailedStatistics,
  DnsServerEntry,
  DnsSettings,
  FilterListInfo,
  FilteringLogActionCode,
  FilteringLogRecord,
  GeneralSettings,
  GeneratedRuleTemplates,
  GmStorageEntry,
  InterceptionMode,
  NetworkSettings,
  OperationResult,
  ParentalControlSettings,
  Period,
  ProtectionSettings,
  ProtectionState,
  RuleGenerationOptions,
  ServiceEvent,
  SieveWireSettings,
  StatisticsSettings,
  StealthModeSettings,
  TrackingSettingsLevel,
  UpdateChannel,
  UpdateInfo,
  UpdateState,
  UserScriptInfo,
  WindowsAdvancedSettings,
  WindowsPrivacyKey,
  WireGuardSettings,
  WizardSettings,
} from './types';

export type EventUnsubscribe = () => void;

/**
 * Clean typed backend/OS bridge contract for SieveWire.
 * Cloud preview uses MockSieveWireBridge (localStorage + simulated live events).
 * Desktop builds swap this for a Tauri v2 invoke() + Named Pipe IPC adapter
 * with zero UI component changes.
 */
export interface SieveWireBridge {
  readonly mode: 'mock' | 'tauri-ipc';

  protection: {
    getState(): Promise<ProtectionState>;
    start(): Promise<OperationResult>;
    stop(): Promise<OperationResult>;
    restart(): Promise<OperationResult>;
    repair(): Promise<OperationResult>;
    setInterceptionMode(mode: InterceptionMode): Promise<OperationResult>;
  };

  adBlocking: {
    getSettings(): Promise<ProtectionSettings>;
    setSettings(patch: Partial<ProtectionSettings>): Promise<OperationResult>;
    getFilterLists(): Promise<FilterListInfo[]>;
    toggleFilterList(id: string, enabled: boolean): Promise<OperationResult>;
    addCustomSubscription(
      name: string,
      sourceUrl: string,
      category: FilterListInfo['category'],
      requiresConsent?: boolean
    ): Promise<OperationResult>;
    removeFilterList(id: string): Promise<OperationResult>;
    checkForFilterUpdates(): Promise<FilterListInfo[]>;
  };

  regionalFilters: {
    getLanguageCodes(): Promise<string[]>;
    setLanguageCodes(codes: string[]): Promise<OperationResult>;
  };

  annoyances: {
    getSettings(): Promise<AnnoyancesSettings>;
    setSettings(patch: Partial<AnnoyancesSettings>): Promise<OperationResult>;
    setForcedFiltersConsent(granted: boolean): Promise<OperationResult>;
  };

  browsingSecurity: {
    isEnabled(): Promise<boolean>;
    setEnabled(enabled: boolean): Promise<OperationResult>;
  };

  parentalControl: {
    getSettings(): Promise<ParentalControlSettings>;
    setSettings(patch: Partial<ParentalControlSettings>): Promise<OperationResult>;
    setPassword(password: string): Promise<OperationResult>;
    verifyPassword(password: string): Promise<boolean>;
    clearPassword(): Promise<OperationResult>;
    getAllowlist(): Promise<string[]>;
    getBlocklist(): Promise<string[]>;
    setAllowlist(domains: string[]): Promise<OperationResult>;
    setBlocklist(domains: string[]): Promise<OperationResult>;
  };

  tracking: {
    getSettings(): Promise<StealthModeSettings>;
    setSettings(patch: Partial<StealthModeSettings>): Promise<OperationResult>;
    resetToLevel(level: TrackingSettingsLevel): Promise<OperationResult>;
  };

  dns: {
    getSettings(): Promise<DnsSettings>;
    setSettings(patch: Partial<DnsSettings>): Promise<OperationResult>;
    getProviders(): Promise<DnsServerEntry[]>;
    selectServer(uid: string): Promise<OperationResult>;
    addOrEditServer(server: DnsServerEntry): Promise<OperationResult>;
    deleteServer(uid: string): Promise<OperationResult>;
    testUpstream(server: DnsServerEntry): Promise<{ ok: boolean; latencyMs: number; error?: string }>;
  };

  antiDpi: {
    getConfig(): Promise<AntiDpiConfiguration>;
    setConfig(patch: Partial<AntiDpiConfiguration>): Promise<OperationResult>;
  };

  wireGuard: {
    getConfig(): Promise<WireGuardSettings>;
    setConfig(patch: Partial<WireGuardSettings>): Promise<OperationResult>;
    importConf(rawConf: string): Promise<OperationResult>;
    toggleEnabled(enabled: boolean): Promise<OperationResult>;
  };

  extensions: {
    getUserscripts(): Promise<UserScriptInfo[]>;
    toggleUserscript(id: string, enabled: boolean): Promise<OperationResult>;
    saveUserscript(script: UserScriptInfo): Promise<OperationResult>;
    addUserscript(script: UserScriptInfo): Promise<OperationResult>;
    deleteUserscript(id: string): Promise<OperationResult>;
    checkUpdates(): Promise<OperationResult>;
    upsertGmValue(scriptId: string, entry: GmStorageEntry): Promise<OperationResult>;
    deleteGmValue(scriptId: string, key: string): Promise<OperationResult>;
    clearGmValues(scriptId: string): Promise<OperationResult>;
  };

  network: {
    getSettings(): Promise<NetworkSettings>;
    setSettings(patch: Partial<NetworkSettings>): Promise<OperationResult>;
    setHttpsExclusions(domains: string[]): Promise<OperationResult>;
    setEvExclusions(domains: string[]): Promise<OperationResult>;
    reinstallCertificate(): Promise<OperationResult>;
  };

  apps: {
    getApplications(): Promise<AppInfoEntry[]>;
    setFilteringStatus(uid: string, filterTraffic: boolean, filterHttps: boolean, routeThroughTunnel: boolean): Promise<OperationResult>;
    setFilterAllStatus(filterTraffic: boolean): Promise<OperationResult>;
    setRouteAllStatus(routeThroughTunnel: boolean): Promise<OperationResult>;
    setFilterUnknownApps(enabled: boolean): Promise<OperationResult>;
    addCustomApp(name: string, path: string, category?: AppInfoEntry['category']): Promise<OperationResult>;
    removeApp(uid: string): Promise<OperationResult>;
    resetAppToDefaults(uid: string): Promise<OperationResult>;
    resetToDefaults(): Promise<OperationResult>;
  };

  windowsPrivacy: {
    getPolicyKeys(): Promise<WindowsPrivacyKey[]>;
    togglePolicyGroup(group: WindowsPrivacyKey['toggleGroup'], blocked: boolean): Promise<OperationResult>;
  };

  statistics: {
    getSettings(): Promise<StatisticsSettings>;
    setSettings(settings: StatisticsSettings): Promise<OperationResult>;
    getCommonStatistic(period: Period): Promise<CommonStatistics>;
    getDnsStatistics(period: Period): Promise<CommonStatistics>;
    getDetailedStatistics(period: Period): Promise<DetailedStatistics>;
    clearStatistics(): Promise<OperationResult>;
  };

  filteringLog: {
    setActive(active: boolean): Promise<OperationResult>;
    getDebugFlags(): Promise<number>;
    getRecentRecords(limit?: number): Promise<FilteringLogRecord[]>;
    simulateBurst(count?: number): Promise<FilteringLogRecord[]>;
    clearRecords(): Promise<OperationResult>;
    getRuleTemplates(record: FilteringLogRecord, action: FilteringLogActionCode): Promise<GeneratedRuleTemplates>;
    generateRule(record: FilteringLogRecord, action: FilteringLogActionCode, options: RuleGenerationOptions): Promise<string>;
    generateRuleFromTemplate(template: string, options: number, record: FilteringLogRecord): Promise<string>;
    processPostApplyRules(ruleText: string, action: FilteringLogActionCode): Promise<FilteringLogRecord[]>;
  };

  filterEditor: {
    getUserRules(scope: 'http' | 'dns'): Promise<string[]>;
    saveUserRules(scope: 'http' | 'dns', rules: string[]): Promise<OperationResult>;
    getDisabledRules(scopeOrFilterId: string): Promise<string[]>;
    saveDisabledRules(scopeOrFilterId: string, disabledRules: string[]): Promise<OperationResult>;
    getFilterListRules(filterId: string): Promise<string[]>;
  };

  updates: {
    getUpdateInfo(): Promise<UpdateInfo>;
    checkForUpdates(): Promise<UpdateInfo>;
    setChannel(channel: UpdateChannel): Promise<OperationResult>;
    simulateUpdateState(state: UpdateState): Promise<UpdateInfo>;
  };

  settings: {
    getEntireSettings(): Promise<SieveWireSettings>;
    getGeneralSettings(): Promise<GeneralSettings>;
    setGeneralSettings(patch: Partial<GeneralSettings>): Promise<OperationResult>;
    getAdvancedSettings(): Promise<WindowsAdvancedSettings>;
    setAdvancedSettings(patch: Partial<WindowsAdvancedSettings>): Promise<OperationResult>;
    resetAdvancedSettings(): Promise<OperationResult>;
    getWizardSettings(): Promise<WizardSettings>;
    setWizardSettings(patch: Partial<WizardSettings>): Promise<OperationResult>;
    exportSettings(): Promise<string>;
    importSettings(rawJson: string): Promise<OperationResult>;
    resetAllToDefaults(): Promise<OperationResult>;
  };

  events: {
    subscribe(listener: (event: ServiceEvent) => void): EventUnsubscribe;
  };
}

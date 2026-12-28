import { SieveWireBridge } from './bridge';
import { createDefaultSettings, DEFAULT_DNS_PROVIDERS } from './defaults';
import {
  CommonStatistics,
  ContentTypeUI,
  FilteringLogActionCode,
  FilteringLogRecord,
  LogRecordBlockType,
  LogRecordType,
  Period,
  ProtectionState,
  RuleGenerationOptions,
  ServiceEvent,
  SieveWireSettings,
  TrackingSettingsLevel,
  UpdateInfo,
  UpdateState,
  errorResult,
  okResult,
} from './types';

const STORAGE_KEY = 'sievewire_phase1_bridge_v1';

interface PersistedMockState {
  protectionState: ProtectionState;
  settings: SieveWireSettings;
  stats: CommonStatistics;
  logs: FilteringLogRecord[];
}

function loadPersisted(): PersistedMockState {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as PersistedMockState;
      if (parsed?.settings?.schemeVersion === '1370') {
        return parsed;
      }
    }
  } catch {
    // Fall back to fresh defaults on parse/storage error
  }

  return {
    protectionState: ProtectionState.Filter,
    settings: createDefaultSettings(),
    stats: {
      period: Period.Day,
      totalRequests: 4821,
      blockedAds: 612,
      blockedTrackers: 384,
      blockedDns: 291,
      savedBytes: 42_850_000,
    },
    logs: [
      {
        requestArgId: 'arg-1001',
        connectionId: 401,
        requestId: 1001,
        processId: 8420,
        time: Date.now() - 45_000,
        elapsedMs: 4,
        url: 'https://securepubads.g.doubleclick.net/tag/js/gpt.js',
        host: 'securepubads.g.doubleclick.net',
        appPath: 'chrome.exe',
        method: 'GET',
        protocolType: 'HTTP/2',
        contentType: ContentTypeUI.Javascript,
        isThirdParty: true,
        isDnsBased: false,
        logRecordType: LogRecordType.Blocked,
        blockType: LogRecordBlockType.UrlFilter,
        rule: '||doubleclick.net^$third-party',
        source: 'EasyList',
        statusCode: 0,
        tlsVersion: 'TLS 1.3',
      },
      {
        requestArgId: 'arg-1002',
        connectionId: 402,
        requestId: 1002,
        processId: 1204,
        time: Date.now() - 28_000,
        elapsedMs: 6,
        url: 'dns://events.data.microsoft.com',
        host: 'events.data.microsoft.com',
        appPath: 'svchost.exe',
        method: 'QUERY',
        protocolType: 'DNS',
        contentType: ContentTypeUI.DNS,
        isThirdParty: true,
        isDnsBased: true,
        logRecordType: LogRecordType.Blocked,
        blockType: LogRecordBlockType.UrlFilter,
        rule: '||events.data.microsoft.com^',
        source: 'OISD Big',
        dnsAnswer: 'NXDOMAIN',
        dnsUpstream: 'https://cloudflare-dns.com/dns-query',
        statusCode: 0,
      },
    ],
  };
}

/**
 * In-memory + localStorage MockSieveWireBridge for cloud browser preview.
 * Emits simulated live ServiceEvents so the desktop shell updates reactively.
 */
export class MockSieveWireBridge implements SieveWireBridge {
  readonly mode = 'mock' as const;
  private store: PersistedMockState;
  private listeners = new Set<(event: ServiceEvent) => void>();
  private tickTimer: number | null = null;
  private logActive = false;

  constructor() {
    this.store = loadPersisted();
    this.startSimulatedEvents();
  }

  private save(): void {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(this.store));
    } catch {
      // Ignore quota errors in restricted sandboxes
    }
  }

  private emit(event: ServiceEvent): void {
    this.listeners.forEach((fn) => fn(event));
  }

  private startSimulatedEvents(): void {
    if (typeof window === 'undefined' || this.tickTimer !== null) return;
    // Gentle periodic live metric update only while protection is active
    this.tickTimer = window.setInterval(() => {
      if (this.store.protectionState !== ProtectionState.Filter) return;
      const bump = Math.floor(Math.random() * 3) + 1;
      const isDns = Math.random() > 0.65;
      this.store.stats = {
        ...this.store.stats,
        totalRequests: this.store.stats.totalRequests + bump + 3,
        blockedAds: this.store.stats.blockedAds + (isDns ? 0 : 1),
        blockedTrackers: this.store.stats.blockedTrackers + (Math.random() > 0.6 ? 1 : 0),
        blockedDns: this.store.stats.blockedDns + (isDns ? 1 : 0),
        savedBytes: this.store.stats.savedBytes + 24_600,
      };
      this.save();
      this.emit({ type: 'StatisticsUpdated', stats: { ...this.store.stats } });
    }, 6000);
  }

  dispose(): void {
    if (this.tickTimer !== null) {
      window.clearInterval(this.tickTimer);
      this.tickTimer = null;
    }
    this.listeners.clear();
  }

  protection: SieveWireBridge['protection'] = {
    getState: async () => this.store.protectionState,
    start: async () => {
      this.store.protectionState = ProtectionState.Filter;
      this.save();
      this.emit({ type: 'ProtectionStateChanged', state: ProtectionState.Filter });
      return okResult();
    },
    stop: async () => {
      this.store.protectionState = ProtectionState.Stopped;
      this.save();
      this.emit({ type: 'ProtectionStateChanged', state: ProtectionState.Stopped });
      return okResult();
    },
    restart: async () => {
      this.store.protectionState = ProtectionState.Restarting;
      this.emit({ type: 'ProtectionStateChanged', state: ProtectionState.Restarting });
      this.store.protectionState = ProtectionState.Filter;
      this.save();
      this.emit({ type: 'ProtectionStateChanged', state: ProtectionState.Filter });
      return okResult();
    },
    repair: async () => {
      this.store.protectionState = ProtectionState.Filter;
      this.save();
      this.emit({ type: 'ProtectionStateChanged', state: ProtectionState.Filter });
      return okResult();
    },
    setInterceptionMode: async (mode) => {
      this.store.settings.networkSettings.filteringMode = mode;
      this.save();
      this.emit({ type: 'NetworkSettingsChanged' });
      return okResult();
    },
  };

  adBlocking: SieveWireBridge['adBlocking'] = {
    getSettings: async () => ({ ...this.store.settings.protectionSettings }),
    setSettings: async (patch) => {
      this.store.settings.protectionSettings = { ...this.store.settings.protectionSettings, ...patch };
      this.save();
      this.emit({ type: 'ProtectionSettingsChanged' });
      return okResult();
    },
    getFilterLists: async () => this.store.settings.filterLists.map((f) => ({ ...f })),
    toggleFilterList: async (id, enabled) => {
      this.store.settings.filterLists = this.store.settings.filterLists.map((f) =>
        f.id === id ? { ...f, enabled } : f
      );
      this.save();
      this.emit({ type: 'FiltersChanged' });
      return okResult();
    },
    checkForFilterUpdates: async () => {
      const now = Date.now();
      this.store.settings.filterLists = this.store.settings.filterLists.map((f) => ({
        ...f,
        lastUpdated: now,
      }));
      this.save();
      this.emit({ type: 'FiltersChanged' });
      return this.store.settings.filterLists.map((f) => ({ ...f }));
    },
  };

  regionalFilters: SieveWireBridge['regionalFilters'] = {
    getLanguageCodes: async () => [...this.store.settings.protectionSettings.regionalFilterCodes],
    setLanguageCodes: async (codes) => {
      this.store.settings.protectionSettings.regionalFilterCodes = [...codes];
      this.save();
      this.emit({ type: 'ProtectionSettingsChanged' });
      return okResult();
    },
  };

  annoyances: SieveWireBridge['annoyances'] = {
    getSettings: async () => ({ ...this.store.settings.protectionSettings.annoyancesSettings }),
    setSettings: async (patch) => {
      this.store.settings.protectionSettings.annoyancesSettings = {
        ...this.store.settings.protectionSettings.annoyancesSettings,
        ...patch,
      };
      this.store.settings.protectionSettings.isAnnoyancesBlockingEnabled =
        this.store.settings.protectionSettings.annoyancesSettings.enabled;
      this.save();
      this.emit({ type: 'ProtectionSettingsChanged' });
      return okResult();
    },
    setForcedFiltersConsent: async (granted) => {
      this.store.settings.protectionSettings.annoyancesSettings.forcedFiltersConsentGranted = granted;
      this.save();
      return okResult();
    },
  };

  browsingSecurity: SieveWireBridge['browsingSecurity'] = {
    isEnabled: async () => this.store.settings.protectionSettings.isBrowsingSecurityEnabled,
    setEnabled: async (enabled) => {
      this.store.settings.protectionSettings.isBrowsingSecurityEnabled = enabled;
      this.save();
      this.emit({ type: 'ProtectionSettingsChanged' });
      return okResult();
    },
  };

  parentalControl: SieveWireBridge['parentalControl'] = {
    getSettings: async () => ({ ...this.store.settings.protectionSettings.parentalControlSettings }),
    setSettings: async (patch) => {
      this.store.settings.protectionSettings.parentalControlSettings = {
        ...this.store.settings.protectionSettings.parentalControlSettings,
        ...patch,
      };
      this.save();
      this.emit({ type: 'ProtectionSettingsChanged' });
      return okResult();
    },
    getAllowlist: async () => [...this.store.settings.parentalAllowlist],
    getBlocklist: async () => [...this.store.settings.parentalBlocklist],
    setAllowlist: async (domains) => {
      this.store.settings.parentalAllowlist = [...domains];
      this.save();
      return okResult();
    },
    setBlocklist: async (domains) => {
      this.store.settings.parentalBlocklist = [...domains];
      this.save();
      return okResult();
    },
  };

  tracking: SieveWireBridge['tracking'] = {
    getSettings: async () => ({ ...this.store.settings.protectionSettings.stealthModeSettings }),
    setSettings: async (patch) => {
      this.store.settings.protectionSettings.stealthModeSettings = {
        ...this.store.settings.protectionSettings.stealthModeSettings,
        ...patch,
      };
      this.store.settings.protectionSettings.isStealthModeEnabled =
        this.store.settings.protectionSettings.stealthModeSettings.enabled;
      this.save();
      this.emit({ type: 'ProtectionSettingsChanged' });
      return okResult();
    },
    resetToLevel: async (level: TrackingSettingsLevel) => {
      const defaults = createDefaultSettings().protectionSettings.stealthModeSettings;
      this.store.settings.protectionSettings.stealthModeSettings = {
        ...defaults,
        level,
        blockThirdPartyCookies: level === TrackingSettingsLevel.High,
        disableThirdPartyCache: level === TrackingSettingsLevel.High,
      };
      this.save();
      this.emit({ type: 'ProtectionSettingsChanged' });
      return okResult();
    },
  };

  dns: SieveWireBridge['dns'] = {
    getSettings: async () => ({ ...this.store.settings.dnsSettings }),
    setSettings: async (patch) => {
      this.store.settings.dnsSettings = { ...this.store.settings.dnsSettings, ...patch };
      this.save();
      this.emit({ type: 'DnsSettingsChanged' });
      return okResult();
    },
    getProviders: async () => [...DEFAULT_DNS_PROVIDERS, ...this.store.settings.dnsSettings.customDnsServers],
    selectServer: async (uid) => {
      const all = [...DEFAULT_DNS_PROVIDERS, ...this.store.settings.dnsSettings.customDnsServers];
      const match = all.find((s) => s.uid === uid);
      if (!match) return errorResult(404, 'DNS provider not found.');
      this.store.settings.dnsSettings.selectedDnsServer = match;
      this.save();
      this.emit({ type: 'DnsSettingsChanged' });
      return okResult();
    },
    addOrEditServer: async (server) => {
      const list = this.store.settings.dnsSettings.customDnsServers;
      const idx = list.findIndex((s) => s.uid === server.uid);
      if (idx >= 0) list[idx] = server;
      else list.push({ ...server, isCustom: true });
      this.save();
      this.emit({ type: 'DnsSettingsChanged' });
      return okResult();
    },
    deleteServer: async (uid) => {
      this.store.settings.dnsSettings.customDnsServers =
        this.store.settings.dnsSettings.customDnsServers.filter((s) => s.uid !== uid);
      this.save();
      this.emit({ type: 'DnsSettingsChanged' });
      return okResult();
    },
  };

  antiDpi: SieveWireBridge['antiDpi'] = {
    getConfig: async () => ({ ...this.store.settings.protectionSettings.stealthModeSettings.antiDpiConfiguration }),
    setConfig: async (patch) => {
      this.store.settings.protectionSettings.stealthModeSettings.antiDpiConfiguration = {
        ...this.store.settings.protectionSettings.stealthModeSettings.antiDpiConfiguration,
        ...patch,
      };
      this.save();
      this.emit({ type: 'ProtectionSettingsChanged' });
      return okResult();
    },
  };

  wireGuard: SieveWireBridge['wireGuard'] = {
    getConfig: async () => ({ ...this.store.settings.wireGuardSettings }),
    setConfig: async (patch) => {
      this.store.settings.wireGuardSettings = { ...this.store.settings.wireGuardSettings, ...patch };
      this.save();
      this.emit({ type: 'WireGuardStateChanged', enabled: this.store.settings.wireGuardSettings.enabled });
      return okResult();
    },
    importConf: async (rawConf) => {
      if (!rawConf.includes('[Interface]') || !rawConf.includes('[Peer]')) {
        return errorResult(400, 'Invalid WireGuard .conf: missing [Interface] or [Peer].');
      }
      this.store.settings.wireGuardSettings.rawConf = rawConf;
      this.save();
      this.emit({ type: 'WireGuardStateChanged', enabled: this.store.settings.wireGuardSettings.enabled });
      return okResult();
    },
    toggleEnabled: async (enabled) => {
      this.store.settings.wireGuardSettings.enabled = enabled;
      if (enabled) this.store.settings.wireGuardSettings.lastHandshakeAt = Date.now();
      this.save();
      this.emit({ type: 'WireGuardStateChanged', enabled });
      return okResult();
    },
  };

  extensions: SieveWireBridge['extensions'] = {
    getUserscripts: async () => this.store.settings.userscripts.map((s) => ({ ...s })),
    toggleUserscript: async (id, enabled) => {
      this.store.settings.userscripts = this.store.settings.userscripts.map((s) =>
        s.id === id ? { ...s, enabled } : s
      );
      this.save();
      this.emit({ type: 'UserscriptsChanged' });
      return okResult();
    },
  };

  network: SieveWireBridge['network'] = {
    getSettings: async () => ({ ...this.store.settings.networkSettings }),
    setSettings: async (patch) => {
      this.store.settings.networkSettings = { ...this.store.settings.networkSettings, ...patch };
      this.save();
      this.emit({ type: 'NetworkSettingsChanged' });
      return okResult();
    },
    reinstallCertificate: async () => okResult(),
  };

  apps: SieveWireBridge['apps'] = {
    getApplications: async () => this.store.settings.apps.map((a) => ({ ...a })),
    setFilteringStatus: async (uid, filterTraffic, filterHttps, routeThroughTunnel) => {
      this.store.settings.apps = this.store.settings.apps.map((a) =>
        a.uid === uid ? { ...a, filterTraffic, filterHttps, routeThroughTunnel } : a
      );
      this.save();
      this.emit({ type: 'ApplicationsChanged' });
      return okResult();
    },
    setFilterAllStatus: async (filterTraffic) => {
      this.store.settings.apps = this.store.settings.apps.map((a) => ({ ...a, filterTraffic }));
      this.save();
      this.emit({ type: 'ApplicationsChanged' });
      return okResult();
    },
    setRouteAllStatus: async (routeThroughTunnel) => {
      this.store.settings.apps = this.store.settings.apps.map((a) => ({ ...a, routeThroughTunnel }));
      this.save();
      this.emit({ type: 'ApplicationsChanged' });
      return okResult();
    },
    setFilterUnknownApps: async (enabled) => {
      this.store.settings.filterUnknownAppsByDefault = enabled;
      this.save();
      return okResult();
    },
    resetToDefaults: async () => {
      this.store.settings.apps = createDefaultSettings().apps;
      this.save();
      this.emit({ type: 'ApplicationsChanged' });
      return okResult();
    },
  };

  windowsPrivacy: SieveWireBridge['windowsPrivacy'] = {
    getPolicyKeys: async () => this.store.settings.windowsPrivacyKeys.map((k) => ({ ...k })),
    togglePolicyGroup: async (group, blocked) => {
      this.store.settings.windowsPrivacyKeys = this.store.settings.windowsPrivacyKeys.map((k) => {
        if (k.toggleGroup !== group) return k;
        if (!k.createIfMissing && k.currentValue === null && !k.hasSnapshot) return k;
        if (blocked) {
          return {
            ...k,
            snapshotValue: k.hasSnapshot ? k.snapshotValue : k.currentValue,
            hasSnapshot: true,
            currentValue: k.blockedValue,
            blocked: true,
          };
        }
        return {
          ...k,
          currentValue: k.hasSnapshot ? k.snapshotValue : k.nominalValue,
          snapshotValue: null,
          hasSnapshot: false,
          blocked: false,
        };
      });
      this.save();
      this.emit({ type: 'WindowsPrivacyChanged' });
      return okResult();
    },
  };

  statistics: SieveWireBridge['statistics'] = {
    getSettings: async () => ({ ...this.store.settings.statisticsSettings }),
    setSettings: async (settings) => {
      this.store.settings.statisticsSettings = { ...settings };
      this.save();
      return okResult();
    },
    getCommonStatistic: async (period) => ({ ...this.store.stats, period }),
    getDnsStatistics: async (period) => ({
      period,
      totalRequests: Math.round(this.store.stats.totalRequests * 0.32),
      blockedAds: 0,
      blockedTrackers: 0,
      blockedDns: this.store.stats.blockedDns,
      savedBytes: 0,
    }),
    clearStatistics: async () => {
      this.store.stats = {
        period: Period.Day,
        totalRequests: 0,
        blockedAds: 0,
        blockedTrackers: 0,
        blockedDns: 0,
        savedBytes: 0,
      };
      this.save();
      this.emit({ type: 'StatisticsUpdated', stats: { ...this.store.stats } });
      return okResult();
    },
  };

  filteringLog: SieveWireBridge['filteringLog'] = {
    setActive: async (active) => {
      this.logActive = active;
      void this.logActive;
      return okResult();
    },
    getRecentRecords: async (limit = 100) => this.store.logs.slice(0, limit),
    clearRecords: async () => {
      this.store.logs = [];
      this.save();
      return okResult();
    },
    generateRule: async (record, action, options) => {
      const prefix = action === FilteringLogActionCode.Unblock ? '@@' : '';
      const mods: string[] = [];
      if (options & RuleGenerationOptions.Important) mods.push('important');
      if (options & RuleGenerationOptions.Thirdparty && !record.isDnsBased) mods.push('third-party');
      return `${prefix}||${record.host}^${mods.length ? `$${mods.join(',')}` : ''}`;
    },
  };

  filterEditor: SieveWireBridge['filterEditor'] = {
    getUserRules: async (scope) =>
      scope === 'http' ? [...this.store.settings.userRulesHttp] : [...this.store.settings.userRulesDns],
    saveUserRules: async (scope, rules) => {
      if (scope === 'http') this.store.settings.userRulesHttp = [...rules];
      else this.store.settings.userRulesDns = [...rules];
      this.save();
      this.emit({ type: 'FilterRuleChanged', scope });
      return okResult();
    },
  };

  updates: SieveWireBridge['updates'] = {
    getUpdateInfo: async (): Promise<UpdateInfo> => ({
      state: UpdateState.UpToDate,
      currentVersion: '0.1.0',
      lastCheckedAt: Date.now(),
    }),
    checkForUpdates: async (): Promise<UpdateInfo> => ({
      state: UpdateState.UpToDate,
      currentVersion: '0.1.0',
      lastCheckedAt: Date.now(),
    }),
  };

  settings: SieveWireBridge['settings'] = {
    getEntireSettings: async () => structuredClone(this.store.settings),
    getGeneralSettings: async () => ({ ...this.store.settings.generalSettings }),
    setGeneralSettings: async (patch) => {
      this.store.settings.generalSettings = { ...this.store.settings.generalSettings, ...patch };
      this.save();
      this.emit({ type: 'GeneralSettingsChanged' });
      return okResult();
    },
    getAdvancedSettings: async () => ({ ...this.store.settings.advancedSettings }),
    setAdvancedSettings: async (patch) => {
      this.store.settings.advancedSettings = { ...this.store.settings.advancedSettings, ...patch };
      this.save();
      this.emit({ type: 'AdvancedSettingsChanged' });
      return okResult();
    },
    resetAdvancedSettings: async () => {
      this.store.settings.advancedSettings = createDefaultSettings().advancedSettings;
      this.save();
      this.emit({ type: 'AdvancedSettingsChanged' });
      return okResult();
    },
    getWizardSettings: async () => ({ ...this.store.settings.wizardSettings }),
    setWizardSettings: async (patch) => {
      this.store.settings.wizardSettings = { ...this.store.settings.wizardSettings, ...patch };
      this.save();
      return okResult();
    },
    exportSettings: async () => JSON.stringify(this.store.settings, null, 2),
    importSettings: async (rawJson) => {
      try {
        const parsed = JSON.parse(rawJson) as SieveWireSettings;
        if (parsed.schemeVersion !== '1370') {
          return errorResult(422, 'Unsupported settings SchemeVersion.');
        }
        this.store.settings = parsed;
        this.save();
        this.emit({ type: 'ProtectionSettingsChanged' });
        return okResult();
      } catch {
        return errorResult(400, 'Invalid JSON payload.');
      }
    },
    resetAllToDefaults: async () => {
      this.store.settings = createDefaultSettings();
      this.store.protectionState = ProtectionState.Filter;
      this.save();
      this.emit({ type: 'SettingsResetToDefault' });
      return okResult();
    },
  };

  events: SieveWireBridge['events'] = {
    subscribe: (listener) => {
      this.listeners.add(listener);
      return () => {
        this.listeners.delete(listener);
      };
    },
  };
}

export const sieveWireBridge: SieveWireBridge = new MockSieveWireBridge();

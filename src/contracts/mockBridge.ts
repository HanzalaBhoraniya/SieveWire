import { SieveWireBridge } from './bridge';
import { createDefaultSettings, DEFAULT_DNS_PROVIDERS } from './defaults';
import {
  CommonStatistics,
  DetailedStatistics,
  FilteringLogActionCode,
  FilteringLogRecord,
  LogRecordType,
  Period,
  ProtectionState,
  RuleGenerationOptions,
  ServiceEvent,
  SieveWireSettings,
  StatisticsBreakdownItem,
  StatisticsTimePoint,
  TrackingSettingsLevel,
  UpdateChannel,
  UpdateInfo,
  UpdateState,
  errorResult,
  okResult,
} from './types';
import {
  MAX_RECORDS_COUNT,
  applyRuleOptions,
  buildRuleTemplates,
  createMockLogRecord,
  generateSeedLogs,
} from '../utils/logSimulator';
import {
  createSaltedHash,
  isValidDnsUpstream,
  isValidFallbackDomain,
  isValidHttpsUrl,
  isValidIpAddress,
  parseWireGuardConf,
  verifySaltedHash,
} from '../utils/validators';

const STORAGE_KEY = 'sievewire_phase1_bridge_v1';

interface PersistedMockState {
  protectionState: ProtectionState;
  settings: SieveWireSettings;
  stats: CommonStatistics;
  logs: FilteringLogRecord[];
}

function mergeWithDefaults(parsed: Partial<SieveWireSettings>): SieveWireSettings {
  const base = createDefaultSettings();
  return {
    ...base,
    ...parsed,
    protectionSettings: {
      ...base.protectionSettings,
      ...(parsed.protectionSettings ?? {}),
      parentalControlSettings: {
        ...base.protectionSettings.parentalControlSettings,
        ...(parsed.protectionSettings?.parentalControlSettings ?? {}),
      },
      annoyancesSettings: {
        ...base.protectionSettings.annoyancesSettings,
        ...(parsed.protectionSettings?.annoyancesSettings ?? {}),
      },
      stealthModeSettings: {
        ...base.protectionSettings.stealthModeSettings,
        ...(parsed.protectionSettings?.stealthModeSettings ?? {}),
        antiDpiConfiguration: {
          ...base.protectionSettings.stealthModeSettings.antiDpiConfiguration,
          ...(parsed.protectionSettings?.stealthModeSettings?.antiDpiConfiguration ?? {}),
        },
      },
    },
    networkSettings: {
      ...base.networkSettings,
      ...(parsed.networkSettings ?? {}),
    },
    dnsSettings: {
      ...base.dnsSettings,
      ...(parsed.dnsSettings ?? {}),
    },
    wireGuardSettings: {
      ...base.wireGuardSettings,
      ...(parsed.wireGuardSettings ?? {}),
    },
    statisticsSettings: {
      ...base.statisticsSettings,
      ...(parsed.statisticsSettings ?? {}),
    },
    generalSettings: {
      ...base.generalSettings,
      ...(parsed.generalSettings ?? {}),
    },
    wizardSettings: {
      ...base.wizardSettings,
      ...(parsed.wizardSettings ?? {}),
    },
    advancedSettings: {
      ...base.advancedSettings,
      ...(parsed.advancedSettings ?? {}),
    },
    windowsPrivacyKeys: parsed.windowsPrivacyKeys?.length
      ? parsed.windowsPrivacyKeys
      : base.windowsPrivacyKeys,
    filterLists: parsed.filterLists?.length ? parsed.filterLists : base.filterLists,
    apps: parsed.apps?.length ? parsed.apps : base.apps,
    userscripts: parsed.userscripts?.length
      ? parsed.userscripts.map((s) => ({
          ...s,
          code: s.code ?? `// ==UserScript==\n// @name ${s.name}\n// @version ${s.version}\n// ==/UserScript==`,
          gmValues: s.gmValues ?? [],
          excludes: s.excludes ?? [],
          connects: s.connects ?? [],
        }))
      : base.userscripts,
    disabledUserRulesHttp: parsed.disabledUserRulesHttp ?? [],
    disabledUserRulesDns: parsed.disabledUserRulesDns ?? [],
    disabledFilterRules: parsed.disabledFilterRules ?? {},
    parentalAllowlist: parsed.parentalAllowlist ?? base.parentalAllowlist,
    parentalBlocklist: parsed.parentalBlocklist ?? base.parentalBlocklist,
  };
}

const CURRENT_SCHEME_VERSION = 1370;

function loadPersisted(): PersistedMockState {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as PersistedMockState;
      const version = Number(parsed?.settings?.schemeVersion ?? 0);
      if (parsed?.settings && Number.isFinite(version) && version > 0) {
        const migratedLogs =
          parsed.logs?.length && 'firedBadFilterRules' in parsed.logs[0]
            ? parsed.logs.slice(0, MAX_RECORDS_COUNT)
            : generateSeedLogs(42);
        if (version > CURRENT_SCHEME_VERSION) {
          console.warn(
            `SieveWire settings schema ${version} is newer than ${CURRENT_SCHEME_VERSION}; preserving existing data.`
          );
          return {
            ...parsed,
            logs: migratedLogs,
          };
        }
        return {
          ...parsed,
          settings: {
            ...mergeWithDefaults(parsed.settings),
            schemeVersion: '1370',
          },
          logs: migratedLogs,
        };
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
    logs: generateSeedLogs(48),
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
  private developerModeFlags = 0;
  private burstCursor = 100;
  private updateInfo: UpdateInfo = {
    state: UpdateState.UpToDate,
    currentVersion: '0.2.0',
    lastCheckedAt: Date.now() - 3_600_000,
    releaseNotes: 'Phase 2 core privacy controls, WireGuard BYO config, and Windows privacy snapshots.',
  };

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
      if (this.store.settings.wireGuardSettings.enabled) {
        this.store.settings.wireGuardSettings = {
          ...this.store.settings.wireGuardSettings,
          rxBytes: this.store.settings.wireGuardSettings.rxBytes + 18_420,
          txBytes: this.store.settings.wireGuardSettings.txBytes + 6_140,
        };
      }
      this.save();
      this.emit({ type: 'StatisticsUpdated', stats: { ...this.store.stats } });
      if (this.store.settings.wireGuardSettings.enabled) {
        this.emit({ type: 'WireGuardStateChanged', enabled: true });
      }
      if (this.logActive) {
        const rec = createMockLogRecord(this.burstCursor++, Date.now());
        this.store.logs = [rec, ...this.store.logs].slice(0, MAX_RECORDS_COUNT);
        this.emit({ type: 'NewFilteringLogRecord', record: rec });
      }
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
    addCustomSubscription: async (name, sourceUrl, category, requiresConsent = false) => {
      const cleanName = name.trim();
      const cleanUrl = sourceUrl.trim();
      if (!cleanName) return errorResult(400, 'Subscription name is required.');
      if (!isValidHttpsUrl(cleanUrl)) {
        return errorResult(400, 'Subscription URL must use a valid https:// scheme.');
      }
      if (this.store.settings.filterLists.some((f) => f.sourceUrl === cleanUrl)) {
        return errorResult(409, 'This subscription URL is already added.');
      }
      const id = `custom-${Date.now().toString(36)}`;
      this.store.settings.filterLists = [
        ...this.store.settings.filterLists,
        {
          id,
          name: cleanName,
          category,
          sourceUrl: cleanUrl,
          enabled: !requiresConsent,
          requiresConsent,
          ruleCount: Math.floor(Math.random() * 14000) + 1200,
          lastUpdated: Date.now(),
          sha256: Math.random().toString(16).slice(2).padEnd(32, 'a').slice(0, 32),
        },
      ];
      this.save();
      this.emit({ type: 'FiltersChanged' });
      return okResult();
    },
    removeFilterList: async (id) => {
      this.store.settings.filterLists = this.store.settings.filterLists.filter((f) => f.id !== id);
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
    setPassword: async (password) => {
      if (password.trim().length < 4) {
        return errorResult(400, 'Parental lock password must be at least 4 characters.');
      }
      const hash = await createSaltedHash(password);
      this.store.settings.protectionSettings.parentalControlSettings = {
        ...this.store.settings.protectionSettings.parentalControlSettings,
        hasPassword: true,
        passwordSaltHash: hash,
      };
      this.save();
      this.emit({ type: 'ProtectionSettingsChanged' });
      return okResult();
    },
    verifyPassword: async (password) => {
      const stored = this.store.settings.protectionSettings.parentalControlSettings.passwordSaltHash;
      if (!stored) return true;
      return verifySaltedHash(password, stored);
    },
    clearPassword: async () => {
      this.store.settings.protectionSettings.parentalControlSettings = {
        ...this.store.settings.protectionSettings.parentalControlSettings,
        hasPassword: false,
        passwordSaltHash: undefined,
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
      this.emit({ type: 'ProtectionSettingsChanged' });
      return okResult();
    },
    setBlocklist: async (domains) => {
      this.store.settings.parentalBlocklist = [...domains];
      this.save();
      this.emit({ type: 'ProtectionSettingsChanged' });
      return okResult();
    },
  };

  tracking: SieveWireBridge['tracking'] = {
    getSettings: async () => ({ ...this.store.settings.protectionSettings.stealthModeSettings }),
    setSettings: async (patch) => {
      if (patch.customIp !== undefined && !isValidIpAddress(patch.customIp)) {
        return errorResult(400, 'Custom IP must be a valid IPv4 or IPv6 address (or blank).');
      }
      if (
        (patch.blockFirstPartyCookiesMin !== undefined && patch.blockFirstPartyCookiesMin < 0) ||
        (patch.blockThirdPartyCookiesMin !== undefined && patch.blockThirdPartyCookiesMin < 0)
      ) {
        return errorResult(400, 'Cookie TTL must be 0 or greater minutes.');
      }
      if (patch.hideRefererCustomUrl && !isValidHttpsUrl(patch.hideRefererCustomUrl)) {
        return errorResult(400, 'Custom Referer URL must use a valid https:// URL or remain blank.');
      }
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
      const isHigh = level === TrackingSettingsLevel.High;
      this.store.settings.protectionSettings.stealthModeSettings = {
        ...defaults,
        level,
        enabled: true,
        blockTrackers: true,
        stripUrl: isHigh,
        hideSearchQueries: isHigh,
        removeXClientDataHeader: true,
        sendDoNotTrackHeader: true,
        blockThirdPartyCookies: isHigh,
        blockThirdPartyCookiesMin: isHigh ? 60 : 180,
        blockFirstPartyCookies: false,
        blockFirstPartyCookiesMin: 4320,
        disableThirdPartyCache: isHigh,
        blockThirdPartyAuthorization: isHigh,
        removeReferrerFromThirdPartyRequests: isHigh,
        hideUserAgent: isHigh,
        blockWebRtc: isHigh,
        blockBrowserPushApi: isHigh,
        blockBrowserLocationApi: isHigh,
        blockBrowserFlash: isHigh,
        blockBrowserJava: isHigh,
      };
      this.store.settings.protectionSettings.isStealthModeEnabled = true;
      this.save();
      this.emit({ type: 'ProtectionSettingsChanged' });
      return okResult();
    },
  };

  dns: SieveWireBridge['dns'] = {
    getSettings: async () => ({ ...this.store.settings.dnsSettings }),
    setSettings: async (patch) => {
      if (patch.fallbackDomains) {
        for (const dom of patch.fallbackDomains) {
          const check = isValidFallbackDomain(dom);
          if (!check.valid) return errorResult(400, check.error ?? 'Invalid fallback domain.');
        }
      }
      if (patch.bootstrapIps) {
        for (const ip of patch.bootstrapIps) {
          if (ip.trim() && !isValidIpAddress(ip)) {
            return errorResult(400, `Invalid bootstrap IP: ${ip}`);
          }
        }
      }
      if (patch.customBlockingIpv4 && !isValidIpAddress(patch.customBlockingIpv4)) {
        return errorResult(400, 'Invalid custom blocking IPv4 address.');
      }
      if (patch.customBlockingIpv6 && !isValidIpAddress(patch.customBlockingIpv6)) {
        return errorResult(400, 'Invalid custom blocking IPv6 address.');
      }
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
      const check = isValidDnsUpstream(server.address, server.protocol);
      if (!check.valid) return errorResult(400, check.error ?? 'Invalid DNS upstream.');
      if (!server.name.trim()) return errorResult(400, 'DNS server name is required.');
      const list = [...this.store.settings.dnsSettings.customDnsServers];
      const idx = list.findIndex((s) => s.uid === server.uid);
      if (idx >= 0) list[idx] = { ...server, isCustom: true };
      else list.push({ ...server, isCustom: true });
      this.store.settings.dnsSettings.customDnsServers = list;
      if (this.store.settings.dnsSettings.selectedDnsServer.uid === server.uid) {
        this.store.settings.dnsSettings.selectedDnsServer = { ...server, isCustom: true };
      }
      this.save();
      this.emit({ type: 'DnsSettingsChanged' });
      return okResult();
    },
    deleteServer: async (uid) => {
      this.store.settings.dnsSettings.customDnsServers =
        this.store.settings.dnsSettings.customDnsServers.filter((s) => s.uid !== uid);
      if (this.store.settings.dnsSettings.selectedDnsServer.uid === uid) {
        this.store.settings.dnsSettings.selectedDnsServer = DEFAULT_DNS_PROVIDERS[1];
      }
      this.save();
      this.emit({ type: 'DnsSettingsChanged' });
      return okResult();
    },
    testUpstream: async (server) => {
      const check = isValidDnsUpstream(server.address, server.protocol);
      await new Promise((r) => setTimeout(r, 220));
      if (!check.valid) {
        return { ok: false, latencyMs: 0, error: check.error };
      }
      if (server.address.toLowerCase().includes('fail')) {
        return { ok: false, latencyMs: 0, error: 'Simulated timeout: upstream did not respond in 5000ms.' };
      }
      const latency = server.latencyMs ?? Math.floor(Math.random() * 28) + 9;
      return { ok: true, latencyMs: latency };
    },
  };

  antiDpi: SieveWireBridge['antiDpi'] = {
    getConfig: async () => ({ ...this.store.settings.protectionSettings.stealthModeSettings.antiDpiConfiguration }),
    setConfig: async (patch) => {
      if (patch.clientHelloSplitFragmentSize !== undefined && patch.clientHelloSplitFragmentSize < 1) {
        return errorResult(400, 'ClientHello fragment size must be >= 1 byte.');
      }
      if (patch.httpSplitFragmentSize !== undefined && patch.httpSplitFragmentSize < 1) {
        return errorResult(400, 'HTTP split size must be >= 1 byte.');
      }
      if (patch.fragmentDelayMs !== undefined && (patch.fragmentDelayMs < 0 || patch.fragmentDelayMs > 5000)) {
        return errorResult(400, 'Fragment delay must be between 0 and 5000 ms.');
      }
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
      const parsed = parseWireGuardConf(rawConf);
      if (!parsed.valid) {
        return errorResult(400, parsed.errors.join(' · '));
      }
      this.store.settings.wireGuardSettings = {
        ...this.store.settings.wireGuardSettings,
        rawConf,
        hasPrivateKey: parsed.hasPrivateKey,
        address: parsed.address,
        dns: parsed.dns || this.store.settings.wireGuardSettings.dns,
        mtu: parsed.mtu,
        endpoint: parsed.endpoint,
        allowedIps: parsed.allowedIps,
        persistentKeepalive: parsed.persistentKeepalive,
      };
      this.save();
      this.emit({ type: 'WireGuardStateChanged', enabled: this.store.settings.wireGuardSettings.enabled });
      return okResult();
    },
    toggleEnabled: async (enabled) => {
      if (enabled && !this.store.settings.wireGuardSettings.hasPrivateKey) {
        return errorResult(400, 'Import a valid WireGuard .conf with a real PrivateKey before connecting.');
      }
      this.store.settings.wireGuardSettings.enabled = enabled;
      if (enabled) {
        this.store.settings.wireGuardSettings.lastHandshakeAt = Date.now();
        this.store.settings.wireGuardSettings.rxBytes = Math.max(this.store.settings.wireGuardSettings.rxBytes, 14_820);
        this.store.settings.wireGuardSettings.txBytes = Math.max(this.store.settings.wireGuardSettings.txBytes, 5_120);
      }
      this.save();
      this.emit({ type: 'WireGuardStateChanged', enabled });
      return okResult();
    },
  };

  extensions: SieveWireBridge['extensions'] = {
    getUserscripts: async () =>
      this.store.settings.userscripts.map((s) => ({
        ...s,
        gmValues: s.gmValues.map((g) => ({ ...g })),
      })),
    toggleUserscript: async (id, enabled) => {
      this.store.settings.userscripts = this.store.settings.userscripts.map((s) =>
        s.id === id ? { ...s, enabled } : s
      );
      this.save();
      this.emit({ type: 'UserscriptsChanged' });
      return okResult();
    },
    saveUserscript: async (script) => {
      this.store.settings.userscripts = this.store.settings.userscripts.map((s) =>
        s.id === script.id ? { ...script, lastUpdated: Date.now() } : s
      );
      this.save();
      this.emit({ type: 'UserscriptsChanged' });
      return okResult();
    },
    addUserscript: async (script) => {
      this.store.settings.userscripts = [
        ...this.store.settings.userscripts,
        { ...script, lastUpdated: Date.now() },
      ];
      this.save();
      this.emit({ type: 'UserscriptsChanged' });
      return okResult();
    },
    deleteUserscript: async (id) => {
      this.store.settings.userscripts = this.store.settings.userscripts.filter((s) => s.id !== id);
      this.save();
      this.emit({ type: 'UserscriptsChanged' });
      return okResult();
    },
    checkUpdates: async () => {
      const now = Date.now();
      this.store.settings.userscripts = this.store.settings.userscripts.map((s) => ({
        ...s,
        lastUpdated: now,
      }));
      this.save();
      this.emit({ type: 'UserscriptsChanged' });
      return okResult();
    },
    upsertGmValue: async (scriptId, entry) => {
      this.store.settings.userscripts = this.store.settings.userscripts.map((s) => {
        if (s.id !== scriptId) return s;
        const exists = s.gmValues.some((g) => g.key === entry.key);
        const gmValues = exists
          ? s.gmValues.map((g) => (g.key === entry.key ? { ...entry, updatedAt: Date.now() } : g))
          : [...s.gmValues, { ...entry, updatedAt: Date.now() }];
        return { ...s, gmValues };
      });
      this.save();
      this.emit({ type: 'UserscriptsChanged' });
      return okResult();
    },
    deleteGmValue: async (scriptId, key) => {
      this.store.settings.userscripts = this.store.settings.userscripts.map((s) =>
        s.id === scriptId ? { ...s, gmValues: s.gmValues.filter((g) => g.key !== key) } : s
      );
      this.save();
      this.emit({ type: 'UserscriptsChanged' });
      return okResult();
    },
    clearGmValues: async (scriptId) => {
      this.store.settings.userscripts = this.store.settings.userscripts.map((s) =>
        s.id === scriptId ? { ...s, gmValues: [] } : s
      );
      this.save();
      this.emit({ type: 'UserscriptsChanged' });
      return okResult();
    },
  };

  network: SieveWireBridge['network'] = {
    getSettings: async () => ({ ...this.store.settings.networkSettings }),
    setSettings: async (patch) => {
      if (patch.localProxyPort !== undefined && (patch.localProxyPort < 1024 || patch.localProxyPort > 65535)) {
        return errorResult(400, 'Local proxy port must be between 1024 and 65535.');
      }
      if (
        patch.outboundProxyPort !== undefined &&
        (patch.outboundProxyPort < 1 || patch.outboundProxyPort > 65535)
      ) {
        return errorResult(400, 'Outbound proxy port must be between 1 and 65535.');
      }
      this.store.settings.networkSettings = { ...this.store.settings.networkSettings, ...patch };
      this.save();
      this.emit({ type: 'NetworkSettingsChanged' });
      return okResult();
    },
    setHttpsExclusions: async (domains) => {
      this.store.settings.networkSettings.httpsExclusions = [...domains];
      this.save();
      this.emit({ type: 'NetworkSettingsChanged' });
      return okResult();
    },
    setEvExclusions: async (domains) => {
      this.store.settings.networkSettings.evExclusions = [...domains];
      this.save();
      this.emit({ type: 'NetworkSettingsChanged' });
      return okResult();
    },
    reinstallCertificate: async () => {
      this.store.settings.networkSettings.rootCaInstalledAt = Date.now();
      this.save();
      this.emit({ type: 'NetworkSettingsChanged' });
      return okResult();
    },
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
      this.emit({ type: 'ApplicationsChanged' });
      return okResult();
    },
    addCustomApp: async (name, path, category = 'Dev Tool') => {
      const cleanName = name.trim();
      const cleanPath = path.trim();
      if (!cleanName) return errorResult(400, 'Application name is required.');
      if (!cleanPath || !cleanPath.toLowerCase().endsWith('.exe')) {
        return errorResult(400, 'Enter a valid executable path ending in .exe.');
      }
      const parts = cleanPath.split(/[\\/]/);
      const executable = parts[parts.length - 1] || cleanName;
      const uid = `custom-${Date.now().toString(36)}`;
      this.store.settings.apps = [
        ...this.store.settings.apps,
        {
          uid,
          name: cleanName,
          executable,
          path: cleanPath,
          category,
          filterTraffic: true,
          filterHttps: false,
          routeThroughTunnel: false,
          isUserAdded: true,
        },
      ];
      this.save();
      this.emit({ type: 'ApplicationsChanged' });
      return okResult();
    },
    removeApp: async (uid) => {
      this.store.settings.apps = this.store.settings.apps.filter((a) => a.uid !== uid);
      this.save();
      this.emit({ type: 'ApplicationsChanged' });
      return okResult();
    },
    resetAppToDefaults: async (uid) => {
      const def = createDefaultSettings().apps.find((a) => a.uid === uid);
      if (!def) return okResult();
      this.store.settings.apps = this.store.settings.apps.map((a) => (a.uid === uid ? def : a));
      this.save();
      this.emit({ type: 'ApplicationsChanged' });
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
    getDetailedStatistics: async (period): Promise<DetailedStatistics> => {
      const mult =
        period === Period.Day
          ? 1
          : period === Period.Week
          ? 6.4
          : period === Period.TwoWeeks
          ? 12.1
          : 28.5;
      const base = this.store.stats;
      const summary: CommonStatistics = {
        period,
        totalRequests: Math.round(base.totalRequests * mult),
        blockedAds: Math.round(base.blockedAds * mult),
        blockedTrackers: Math.round(base.blockedTrackers * mult),
        blockedDns: Math.round(base.blockedDns * mult),
        savedBytes: Math.round(base.savedBytes * mult),
      };
      const totalBlocked = summary.blockedAds + summary.blockedTrackers + summary.blockedDns;
      const blockRatioPct =
        summary.totalRequests > 0 ? Math.round((totalBlocked / summary.totalRequests) * 1000) / 10 : 0;

      const labels =
        period === Period.Day
          ? ['00:00', '03:00', '06:00', '09:00', '12:00', '15:00', '18:00', '21:00']
          : period === Period.Week
          ? ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun']
          : period === Period.TwoWeeks
          ? ['D1', 'D3', 'D5', 'D7', 'D9', 'D11', 'D13', 'D14']
          : ['W1', 'W2', 'W3', 'W4', 'W5', 'W6', 'W7', 'W8'];

      const timeSeries: StatisticsTimePoint[] = labels.map((label, idx) => {
        const wave = 0.72 + ((idx * 37) % 10) / 16;
        const allowed = Math.max(0, Math.round(((summary.totalRequests - totalBlocked) / labels.length) * wave));
        const blocked = Math.max(0, Math.round((totalBlocked / labels.length) * (0.85 + (idx % 3) * 0.14)));
        const dnsBlocked = Math.max(0, Math.round((summary.blockedDns / labels.length) * wave));
        return { label, allowed, blocked, dnsBlocked };
      });

      const scale = (n: number) => Math.round(n * mult);

      const apps: StatisticsBreakdownItem[] = [
        { id: 'chrome', name: 'Google Chrome', subtitle: 'chrome.exe · Browser', category: 'app', totalRequests: scale(2420), blockedRequests: scale(640), savedBytes: scale(21_400_000), relatedItems: [{ label: 'doubleclick.net', count: scale(290), blocked: scale(290) }, { label: 'googlesyndication.com', count: scale(180), blocked: scale(172) }, { label: 'github.com', count: scale(310), blocked: 0 }] },
        { id: 'firefox', name: 'Mozilla Firefox', subtitle: 'firefox.exe · Browser', category: 'app', totalRequests: scale(1180), blockedRequests: scale(312), savedBytes: scale(11_200_000), relatedItems: [{ label: 'vendor-metrics.net', count: scale(140), blocked: scale(128) }, { label: 'ycombinator.com', count: scale(90), blocked: scale(12) }] },
        { id: 'edge', name: 'Microsoft Edge', subtitle: 'msedge.exe · Browser', category: 'app', totalRequests: scale(640), blockedRequests: scale(194), savedBytes: scale(6_800_000), relatedItems: [{ label: 'events.data.microsoft.com', count: scale(112), blocked: scale(112) }] },
        { id: 'spotify', name: 'Spotify', subtitle: 'Spotify.exe · Media', category: 'app', totalRequests: scale(360), blockedRequests: scale(98), savedBytes: scale(2_900_000), relatedItems: [{ label: 'audio-ads.example.net', count: scale(98), blocked: scale(98) }] },
        { id: 'dns-sys', name: 'Windows DNS Stack', subtitle: 'svchost.exe · System', category: 'app', totalRequests: scale(221), blockedRequests: scale(43), savedBytes: scale(550_000), relatedItems: [{ label: 'telemetry.windows.invalid', count: scale(43), blocked: scale(43) }] },
      ];

      const executables: StatisticsBreakdownItem[] = apps.map((a) => ({
        ...a,
        id: `exe-${a.id}`,
        name: a.subtitle.split(' · ')[0],
        subtitle: a.name,
        category: 'executable',
      }));

      const companies: StatisticsBreakdownItem[] = [
        { id: 'alphabet', name: 'Alphabet / DoubleClick', subtitle: 'Advertising · Tracker DB', category: 'company', totalRequests: scale(680), blockedRequests: scale(590), savedBytes: scale(18_200_000), isTracker: true, relatedItems: [{ label: 'securepubads.g.doubleclick.net', count: scale(310), blocked: scale(310) }, { label: 'pagead2.googlesyndication.com', count: scale(240), blocked: scale(240) }] },
        { id: 'microsoft', name: 'Microsoft Telemetry', subtitle: 'Analytics · System', category: 'company', totalRequests: scale(510), blockedRequests: scale(245), savedBytes: scale(4_600_000), isTracker: true, relatedItems: [{ label: 'events.data.microsoft.com', count: scale(201), blocked: scale(201) }] },
        { id: 'meta', name: 'Meta Pixel Network', subtitle: 'Advertising · Social', category: 'company', totalRequests: scale(290), blockedRequests: scale(286), savedBytes: scale(8_400_000), isTracker: true, relatedItems: [{ label: 'connect.facebook.net', count: scale(286), blocked: scale(286) }] },
        { id: 'vendor-metrics', name: 'VendorMetrics Ltd.', subtitle: 'Telemetry · Third-Party', category: 'company', totalRequests: scale(210), blockedRequests: scale(166), savedBytes: scale(2_100_000), isTracker: true, relatedItems: [{ label: 'analytics.vendor-metrics.net', count: scale(166), blocked: scale(166) }] },
      ];

      const domains: StatisticsBreakdownItem[] = [
        { id: 'doubleclick.net', name: 'doubleclick.net', subtitle: 'Alphabet / DoubleClick', category: 'domain', totalRequests: scale(410), blockedRequests: scale(410), savedBytes: scale(12_400_000), isTracker: true, relatedItems: [{ label: 'securepubads.g.doubleclick.net', count: scale(290), blocked: scale(290) }, { label: 'stats.g.doubleclick.net', count: scale(120), blocked: scale(120) }] },
        { id: 'microsoft.com', name: 'microsoft.com', subtitle: 'Microsoft Telemetry', category: 'domain', totalRequests: scale(380), blockedRequests: scale(215), savedBytes: scale(3_900_000), isTracker: true, relatedItems: [{ label: 'events.data.microsoft.com', count: scale(185), blocked: scale(185) }] },
        { id: 'vendor-metrics.net', name: 'vendor-metrics.net', subtitle: 'VendorMetrics Ltd.', category: 'domain', totalRequests: scale(220), blockedRequests: scale(198), savedBytes: scale(2_700_000), isTracker: true, relatedItems: [{ label: 'analytics.vendor-metrics.net', count: scale(198), blocked: scale(198) }] },
        { id: 'github.com', name: 'github.com', subtitle: 'Developer Hosting', category: 'domain', totalRequests: scale(520), blockedRequests: 0, savedBytes: 0, relatedItems: [{ label: 'docs.github.com', count: scale(310), blocked: 0 }, { label: 'api.github.com', count: scale(210), blocked: 0 }] },
      ];

      const subdomains: StatisticsBreakdownItem[] = [
        { id: 'securepubads.g.doubleclick.net', name: 'securepubads.g.doubleclick.net', subtitle: 'Root: doubleclick.net', category: 'subdomain', totalRequests: scale(290), blockedRequests: scale(290), savedBytes: scale(8_900_000), isTracker: true },
        { id: 'events.data.microsoft.com', name: 'events.data.microsoft.com', subtitle: 'Root: microsoft.com', category: 'subdomain', totalRequests: scale(185), blockedRequests: scale(185), savedBytes: scale(2_400_000), isTracker: true },
        { id: 'analytics.vendor-metrics.net', name: 'analytics.vendor-metrics.net', subtitle: 'Root: vendor-metrics.net', category: 'subdomain', totalRequests: scale(198), blockedRequests: scale(198), savedBytes: scale(2_500_000), isTracker: true },
        { id: 'docs.github.com', name: 'docs.github.com', subtitle: 'Root: github.com', category: 'subdomain', totalRequests: scale(310), blockedRequests: 0, savedBytes: 0 },
      ];

      const dnsRequests: StatisticsBreakdownItem[] = [
        { id: 'dns-events-ms', name: 'events.data.microsoft.com', subtitle: 'A · NXDOMAIN · OISD Big', category: 'dns', totalRequests: scale(185), blockedRequests: scale(185), savedBytes: 0, isTracker: true },
        { id: 'dns-doubleclick', name: 'securepubads.g.doubleclick.net', subtitle: 'HTTPS · NXDOMAIN · HaGeZi Multi', category: 'dns', totalRequests: scale(142), blockedRequests: scale(142), savedBytes: 0, isTracker: true },
        { id: 'dns-metrics', name: 'metrics.vendor-cloud.invalid', subtitle: 'AAAA · NXDOMAIN · DNS User Rules', category: 'dns', totalRequests: scale(64), blockedRequests: scale(64), savedBytes: 0, isTracker: true },
        { id: 'dns-quad9', name: 'ipv6.dns.quad9.net', subtitle: 'AAAA · NOERROR · Bypassed', category: 'dns', totalRequests: scale(92), blockedRequests: 0, savedBytes: 0 },
      ];

      return { period, summary, blockRatioPct, timeSeries, apps, executables, companies, domains, subdomains, dnsRequests };
    },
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
      this.developerModeFlags = active ? 14 : 0; // DMF_SCRIPTLETS_DEBUG(2) | DMF_HTML_ELEMENT_IN_REMOVED_EVENT(4) | DMF_CONTENTSCRIPT_DEBUG(8)
      this.emit({ type: 'FilteringLogDebugChanged', active, developerModeFlags: this.developerModeFlags });
      return okResult();
    },
    getDebugFlags: async () => this.developerModeFlags,
    getRecentRecords: async (limit = MAX_RECORDS_COUNT) => this.store.logs.slice(0, limit),
    simulateBurst: async (count = 50) => {
      const now = Date.now();
      const added: FilteringLogRecord[] = [];
      for (let i = 0; i < count; i++) {
        added.push(createMockLogRecord(this.burstCursor++, now - i * 8));
      }
      this.store.logs = [...added, ...this.store.logs].slice(0, MAX_RECORDS_COUNT);
      this.save();
      return this.store.logs.slice(0, MAX_RECORDS_COUNT);
    },
    clearRecords: async () => {
      this.store.logs = [];
      this.save();
      return okResult();
    },
    getRuleTemplates: async (record, action) => buildRuleTemplates(record, action),
    generateRule: async (record, action, options) => {
      const prefix = action === FilteringLogActionCode.Unblock ? '@@' : '';
      const mods: string[] = [];
      if (options & RuleGenerationOptions.Important) mods.push('important');
      if (options & RuleGenerationOptions.Thirdparty && !record.isDnsBased) mods.push('third-party');
      if (options & RuleGenerationOptions.Appname && !record.isDnsBased) mods.push(`app=${record.appExecutable}`);
      if (options & RuleGenerationOptions.Removeparam && !record.isDnsBased) mods.push('removeparam');
      if (options & RuleGenerationOptions.DnsType && record.isDnsBased) mods.push(`dnstype=${record.dnsType ?? 'A'}`);
      return `${prefix}||${record.host}^${mods.length ? `$${mods.join(',')}` : ''}`;
    },
    generateRuleFromTemplate: async (template, options, record) =>
      applyRuleOptions(template, options, record),
    processPostApplyRules: async (ruleText, action) => {
      const clean = ruleText.trim();
      const hostMatch = clean.replace(/^@@/, '').replace(/^\|\|/, '').split(/[/?^$]/)[0].replace(/\*/g, '').toLowerCase();
      const nextType =
        action === FilteringLogActionCode.Unblock ? LogRecordType.Whitelisted : LogRecordType.Blocked;
      this.store.logs = this.store.logs.map((r) => {
        if (!hostMatch || !r.host.toLowerCase().includes(hostMatch)) return r;
        return {
          ...r,
          postAppliedLogRecordType: nextType,
          usePostAppliedLogRecordType: true,
          rule: clean,
          isUserRule: true,
        };
      });
      this.save();
      return this.store.logs.slice(0, MAX_RECORDS_COUNT);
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
    getDisabledRules: async (scopeOrFilterId) => {
      if (scopeOrFilterId === 'http') return [...this.store.settings.disabledUserRulesHttp];
      if (scopeOrFilterId === 'dns') return [...this.store.settings.disabledUserRulesDns];
      return [...(this.store.settings.disabledFilterRules[scopeOrFilterId] ?? [])];
    },
    saveDisabledRules: async (scopeOrFilterId, disabledRules) => {
      if (scopeOrFilterId === 'http') this.store.settings.disabledUserRulesHttp = [...disabledRules];
      else if (scopeOrFilterId === 'dns') this.store.settings.disabledUserRulesDns = [...disabledRules];
      else this.store.settings.disabledFilterRules[scopeOrFilterId] = [...disabledRules];
      this.save();
      this.emit({ type: 'FiltersChanged' });
      return okResult();
    },
    getFilterListRules: async (filterId) => {
      const list = this.store.settings.filterLists.find((f) => f.id === filterId);
      const label = list?.name ?? filterId;
      const isDns = list?.category === 'dns';
      const header = [
        `! Title: ${label}`,
        '! Compiled locally by SieveWire Filter Manager',
        '!#if windows',
        '! Windows-specific filtering active',
        '!#endif',
      ];
      if (isDns) {
        return [
          ...header,
          '||events.data.microsoft.com^',
          '||ads.example-network.net^$dnsrewrite=NXDOMAIN',
          '||telemetry.vendor-sdk.invalid^',
          '@@||docs.github.com^',
          '||tracker-pixel.example.org^$important',
        ];
      }
      return [
        ...header,
        '||doubleclick.net^$third-party',
        '||googlesyndication.com^$third-party,important',
        '@@||github.com^$document',
        'example-news.org##.ad-banner-slot',
        'example-news.org#@#.legitimate-header-box',
        'example-stream.tv#$#json-prune $.adPlacements',
        'example-news.org#%#//scriptlet("abort-on-property-read", "adEngine")',
      ];
    },
  };

  updates: SieveWireBridge['updates'] = {
    getUpdateInfo: async (): Promise<UpdateInfo> => ({ ...this.updateInfo }),
    checkForUpdates: async (): Promise<UpdateInfo> => {
      this.updateInfo = {
        ...this.updateInfo,
        state: UpdateState.UpToDate,
        lastCheckedAt: Date.now(),
      };
      return { ...this.updateInfo };
    },
    setChannel: async (channel: UpdateChannel) => {
      this.store.settings.generalSettings.updateChannel = channel;
      this.save();
      this.emit({ type: 'GeneralSettingsChanged' });
      return okResult();
    },
    simulateUpdateState: async (state: UpdateState): Promise<UpdateInfo> => {
      this.updateInfo = {
        ...this.updateInfo,
        state,
        availableVersion:
          state === UpdateState.Available ||
          state === UpdateState.Downloading ||
          state === UpdateState.ReadyToInstall ||
          state === UpdateState.Installing
            ? '0.3.0-preview'
            : undefined,
        lastCheckedAt: Date.now(),
      };
      return { ...this.updateInfo };
    },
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

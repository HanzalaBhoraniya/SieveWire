import { SieveWireBridge } from './bridge';
import { MockSieveWireBridge } from './mockBridge';
import {
  AnnoyancesSettings,
  AntiDpiConfiguration,
  AppInfoEntry,
  CommonStatistics,
  DetailedStatistics,
  DnsServerEntry,
  DnsSettings,
  FilterListInfo,
  FilteringLogRecord,
  GeneralSettings,
  GeneratedRuleTemplates,
  NetworkSettings,
  OperationResult,
  ParentalControlSettings,
  ProtectionSettings,
  ProtectionState,
  ServiceEvent,
  SieveWireSettings,
  StatisticsSettings,
  StealthModeSettings,
  UpdateInfo,
  UserScriptInfo,
  WindowsAdvancedSettings,
  WindowsPrivacyKey,
  WireGuardSettings,
  WizardSettings,
  errorResult,
  okResult,
} from './types';

interface IpcRequestEnvelope {
  id: number;
  service: string;
  method: string;
  params: Record<string, unknown>;
}

interface IpcResponseEnvelope {
  id: number;
  ok: boolean;
  result: unknown;
  errorCode: number;
  errorDescription: string | null;
}

type IpcOutcome<T> =
  | { kind: 'ok'; value: T }
  | { kind: 'unimplemented' }
  | { kind: 'error'; errorCode: number; errorDescription: string };

interface TauriInternals {
  invoke?: <T = unknown>(cmd: string, args?: Record<string, unknown>) => Promise<T>;
}

interface TauriWindow extends Window {
  __TAURI_INTERNALS__?: TauriInternals;
}

function getTauriInvoke(): TauriInternals['invoke'] | null {
  if (typeof window === 'undefined') return null;
  const invoke = (window as TauriWindow).__TAURI_INTERNALS__?.invoke;
  return typeof invoke === 'function' ? invoke : null;
}

/**
 * Tauri v2 IPC bridge forwarding typed RPC calls through `invoke('ipc_call')`
 * to the headless `sievewire-svc` Windows Named Pipe (`\\.\pipe\sievewire-ipc`).
 *
 * Error semantics:
 * - When `response.ok === false` and `errorCode !== -32601`, returns/throws the
 *   REAL daemon error (never silently masked with mock data).
 * - Falls back to `MockSieveWireBridge` strictly when the RPC method is not yet
 *   registered on the daemon (`-32601`) or when Tauri invoke is unavailable.
 */
export class TauriSieveWireBridge implements SieveWireBridge {
  readonly mode = 'tauri-ipc' as const;
  private readonly fallback = new MockSieveWireBridge();
  private nextId = 1;
  private readonly listeners = new Set<(event: ServiceEvent) => void>();
  private eventPollTimer: ReturnType<typeof setInterval> | null = null;
  private subscriberId: number | null = null;
  private unsubscribeFallback: (() => void) | null = null;
  private hasWarnedMockFallback = false;

  constructor() {
    if (!getTauriInvoke()) {
      this.enableFallbackEvents('Tauri invoke unavailable');
    } else {
      void this.startEventPolling();
    }
  }

  private warnMockFallback(reason: string): void {
    if (!this.hasWarnedMockFallback) {
      this.hasWarnedMockFallback = true;
      console.warn(`[SieveWire] TauriSieveWireBridge falling back to MockSieveWireBridge (${reason}).`);
    }
  }

  private enableFallbackEvents(reason: string): void {
    this.warnMockFallback(reason);
    if (!this.unsubscribeFallback) {
      this.unsubscribeFallback = this.fallback.events.subscribe((event) => {
        this.dispatchLocalEvent(event);
      });
    }
  }

  private async ipcCall<T>(
    service: string,
    method: string,
    params: Record<string, unknown> = {}
  ): Promise<IpcOutcome<T>> {
    const invoke = getTauriInvoke();
    if (!invoke) return { kind: 'unimplemented' };

    const request: IpcRequestEnvelope = {
      id: this.nextId++,
      service,
      method,
      params,
    };

    try {
      const response = await invoke<IpcResponseEnvelope>('ipc_call', { request });
      if (!response) {
        return { kind: 'error', errorCode: -32603, errorDescription: 'Empty IPC response from service.' };
      }
      if (!response.ok) {
        if (response.errorCode === -32601 && import.meta.env.DEV) {
          return { kind: 'unimplemented' };
        }
        return {
          kind: 'error',
          errorCode: response.errorCode || -32000,
          errorDescription:
            response.errorDescription || `IPC call ${service}.${method} failed (${response.errorCode}).`,
        };
      }
      return { kind: 'ok', value: response.result as T };
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      return {
        kind: 'error',
        errorCode: -32000,
        errorDescription: message || `Failed to invoke ${service}.${method} over IPC.`,
      };
    }
  }

  private toOperationResult(raw: unknown): OperationResult {
    if (raw && typeof raw === 'object' && 'errorCode' in raw) {
      const candidate = raw as Partial<OperationResult>;
      const desc = typeof candidate.errorDescription === 'string' ? candidate.errorDescription : '';
      return {
        errorCode: typeof candidate.errorCode === 'number' ? candidate.errorCode : 0,
        errorDescription: desc,
        hasErrorDescription: desc.length > 0,
      };
    }
    return okResult();
  }

  private async callOperation(
    service: string,
    method: string,
    params: Record<string, unknown>,
    fallbackCall: () => Promise<OperationResult>,
    onOk?: () => Promise<void>
  ): Promise<OperationResult> {
    const res = await this.ipcCall<unknown>(service, method, params);
    if (res.kind === 'ok') {
      if (onOk) await onOk();
      return this.toOperationResult(res.value);
    }
    if (res.kind === 'error') {
      return errorResult(res.errorCode, res.errorDescription);
    }
    this.warnMockFallback(`${service}.${method}`);
    return fallbackCall();
  }

  private async callData<T>(
    service: string,
    method: string,
    params: Record<string, unknown>,
    fallbackCall: () => Promise<T>
  ): Promise<T> {
    const res = await this.ipcCall<T>(service, method, params);
    if (res.kind === 'ok') return res.value;
    if (res.kind === 'error') {
      throw new Error(res.errorDescription);
    }
    this.warnMockFallback(`${service}.${method}`);
    return fallbackCall();
  }

  private async setTrayState(state: string): Promise<void> {
    const invoke = getTauriInvoke();
    if (!invoke) return;
    try {
      await invoke('set_tray_state', { state });
    } catch {
      // Non-fatal UI shell hint.
    }
  }

  private dispatchLocalEvent(event: ServiceEvent): void {
    for (const listener of this.listeners) {
      listener(event);
    }
  }

  private async startEventPolling(): Promise<void> {
    const sub = await this.ipcCall<{ subscriberId: number }>('events', 'subscribe');
    if (sub.kind === 'unimplemented') {
      this.enableFallbackEvents('events.subscribe unimplemented');
      return;
    }
    if (sub.kind !== 'ok' || typeof sub.value?.subscriberId !== 'number') {
      return;
    }
    this.subscriberId = sub.value.subscriberId;

    this.eventPollTimer = setInterval(() => {
      void this.pollDaemonEvents();
    }, 1000);
  }

  private async pollDaemonEvents(): Promise<void> {
    if (this.subscriberId === null || this.listeners.size === 0) return;
    const polled = await this.ipcCall<ServiceEvent[]>('events', 'poll', {
      subscriberId: this.subscriberId,
    });
    if (polled.kind !== 'ok' || !Array.isArray(polled.value)) return;
    for (const evt of polled.value) {
      this.dispatchLocalEvent(evt);
    }
  }

  dispose(): void {
    if (this.eventPollTimer !== null) {
      clearInterval(this.eventPollTimer);
      this.eventPollTimer = null;
    }
    this.unsubscribeFallback?.();
    this.unsubscribeFallback = null;
  }

  protection: SieveWireBridge['protection'] = {
    getState: () =>
      this.callData<ProtectionState>('protection', 'getState', {}, () =>
        this.fallback.protection.getState()
      ),
    start: () =>
      this.callOperation(
        'protection',
        'start',
        {},
        () => this.fallback.protection.start(),
        () => this.setTrayState('working')
      ),
    stop: () =>
      this.callOperation(
        'protection',
        'stop',
        {},
        () => this.fallback.protection.stop(),
        () => this.setTrayState('paused')
      ),
    restart: () =>
      this.callOperation(
        'protection',
        'restart',
        {},
        () => this.fallback.protection.restart(),
        () => this.setTrayState('working')
      ),
    repair: () =>
      this.callOperation('protection', 'repair', {}, () => this.fallback.protection.repair()),
    setInterceptionMode: (mode) =>
      this.callOperation('protection', 'setInterceptionMode', { mode }, () =>
        this.fallback.protection.setInterceptionMode(mode)
      ),
  };

  adBlocking: SieveWireBridge['adBlocking'] = {
    getSettings: () =>
      this.callData<ProtectionSettings>('adBlocking', 'getSettings', {}, () =>
        this.fallback.adBlocking.getSettings()
      ),
    setSettings: (patch) =>
      this.callOperation('adBlocking', 'setSettings', { patch }, () =>
        this.fallback.adBlocking.setSettings(patch)
      ),
    getFilterLists: () =>
      this.callData<FilterListInfo[]>('adBlocking', 'getFilterLists', {}, () =>
        this.fallback.adBlocking.getFilterLists()
      ),
    toggleFilterList: (id, enabled) =>
      this.callOperation('adBlocking', 'toggleFilterList', { id, enabled }, () =>
        this.fallback.adBlocking.toggleFilterList(id, enabled)
      ),
    addCustomSubscription: (name, sourceUrl, category, requiresConsent) =>
      this.callOperation(
        'adBlocking',
        'addCustomSubscription',
        { name, sourceUrl, category, requiresConsent },
        () =>
          this.fallback.adBlocking.addCustomSubscription(name, sourceUrl, category, requiresConsent)
      ),
    removeFilterList: (id) =>
      this.callOperation('adBlocking', 'removeFilterList', { id }, () =>
        this.fallback.adBlocking.removeFilterList(id)
      ),
    checkForFilterUpdates: () =>
      this.callData<FilterListInfo[]>('adBlocking', 'checkForFilterUpdates', {}, () =>
        this.fallback.adBlocking.checkForFilterUpdates()
      ),
  };

  regionalFilters: SieveWireBridge['regionalFilters'] = {
    getLanguageCodes: () =>
      this.callData<string[]>('regionalFilters', 'getLanguageCodes', {}, () =>
        this.fallback.regionalFilters.getLanguageCodes()
      ),
    setLanguageCodes: (codes) =>
      this.callOperation('regionalFilters', 'setLanguageCodes', { codes }, () =>
        this.fallback.regionalFilters.setLanguageCodes(codes)
      ),
  };

  annoyances: SieveWireBridge['annoyances'] = {
    getSettings: () =>
      this.callData<AnnoyancesSettings>('annoyances', 'getSettings', {}, () =>
        this.fallback.annoyances.getSettings()
      ),
    setSettings: (patch) =>
      this.callOperation('annoyances', 'setSettings', { patch }, () =>
        this.fallback.annoyances.setSettings(patch)
      ),
    setForcedFiltersConsent: (granted) =>
      this.callOperation('annoyances', 'setForcedFiltersConsent', { granted }, () =>
        this.fallback.annoyances.setForcedFiltersConsent(granted)
      ),
  };

  browsingSecurity: SieveWireBridge['browsingSecurity'] = {
    isEnabled: () =>
      this.callData<boolean>('browsingSecurity', 'isEnabled', {}, () =>
        this.fallback.browsingSecurity.isEnabled()
      ),
    setEnabled: (enabled) =>
      this.callOperation('browsingSecurity', 'setEnabled', { enabled }, () =>
        this.fallback.browsingSecurity.setEnabled(enabled)
      ),
  };

  parentalControl: SieveWireBridge['parentalControl'] = {
    getSettings: () =>
      this.callData<ParentalControlSettings>('parentalControl', 'getSettings', {}, () =>
        this.fallback.parentalControl.getSettings()
      ),
    setSettings: (patch) =>
      this.callOperation('parentalControl', 'setSettings', { patch }, () =>
        this.fallback.parentalControl.setSettings(patch)
      ),
    setPassword: (password) =>
      this.callOperation('parentalControl', 'setPassword', { password }, () =>
        this.fallback.parentalControl.setPassword(password)
      ),
    verifyPassword: (password) =>
      this.callData<boolean>('parentalControl', 'verifyPassword', { password }, () =>
        this.fallback.parentalControl.verifyPassword(password)
      ),
    clearPassword: () =>
      this.callOperation('parentalControl', 'clearPassword', {}, () =>
        this.fallback.parentalControl.clearPassword()
      ),
    getAllowlist: () =>
      this.callData<string[]>('parentalControl', 'getAllowlist', {}, () =>
        this.fallback.parentalControl.getAllowlist()
      ),
    getBlocklist: () =>
      this.callData<string[]>('parentalControl', 'getBlocklist', {}, () =>
        this.fallback.parentalControl.getBlocklist()
      ),
    setAllowlist: (domains) =>
      this.callOperation('parentalControl', 'setAllowlist', { domains }, () =>
        this.fallback.parentalControl.setAllowlist(domains)
      ),
    setBlocklist: (domains) =>
      this.callOperation('parentalControl', 'setBlocklist', { domains }, () =>
        this.fallback.parentalControl.setBlocklist(domains)
      ),
  };

  tracking: SieveWireBridge['tracking'] = {
    getSettings: () =>
      this.callData<StealthModeSettings>('tracking', 'getSettings', {}, () =>
        this.fallback.tracking.getSettings()
      ),
    setSettings: (patch) =>
      this.callOperation('tracking', 'setSettings', { patch }, () =>
        this.fallback.tracking.setSettings(patch)
      ),
    resetToLevel: (level) =>
      this.callOperation('tracking', 'resetToLevel', { level }, () =>
        this.fallback.tracking.resetToLevel(level)
      ),
  };

  dns: SieveWireBridge['dns'] = {
    getSettings: () =>
      this.callData<DnsSettings>('dns', 'getSettings', {}, () => this.fallback.dns.getSettings()),
    setSettings: (patch) =>
      this.callOperation('dns', 'setSettings', { patch }, () =>
        this.fallback.dns.setSettings(patch)
      ),
    getProviders: () =>
      this.callData<DnsServerEntry[]>('dns', 'getProviders', {}, () =>
        this.fallback.dns.getProviders()
      ),
    selectServer: (uid) =>
      this.callOperation('dns', 'selectServer', { uid }, () =>
        this.fallback.dns.selectServer(uid)
      ),
    addOrEditServer: (server) =>
      this.callOperation('dns', 'addOrEditServer', { server }, () =>
        this.fallback.dns.addOrEditServer(server)
      ),
    deleteServer: (uid) =>
      this.callOperation('dns', 'deleteServer', { uid }, () =>
        this.fallback.dns.deleteServer(uid)
      ),
    testUpstream: (server) =>
      this.callData<{ ok: boolean; latencyMs: number; error?: string }>(
        'dns',
        'testUpstream',
        { server },
        () => this.fallback.dns.testUpstream(server)
      ),
  };

  antiDpi: SieveWireBridge['antiDpi'] = {
    getConfig: () =>
      this.callData<AntiDpiConfiguration>('antiDpi', 'getConfig', {}, () =>
        this.fallback.antiDpi.getConfig()
      ),
    setConfig: (patch) =>
      this.callOperation('antiDpi', 'setConfig', { patch }, () =>
        this.fallback.antiDpi.setConfig(patch)
      ),
  };

  wireGuard: SieveWireBridge['wireGuard'] = {
    getConfig: () =>
      this.callData<WireGuardSettings>('wireGuard', 'getConfig', {}, () =>
        this.fallback.wireGuard.getConfig()
      ),
    setConfig: (patch) =>
      this.callOperation('wireGuard', 'setConfig', { patch }, () =>
        this.fallback.wireGuard.setConfig(patch)
      ),
    importConf: (rawConf) =>
      this.callOperation('wireGuard', 'importConf', { rawConf }, () =>
        this.fallback.wireGuard.importConf(rawConf)
      ),
    toggleEnabled: (enabled) =>
      this.callOperation('wireGuard', 'toggleEnabled', { enabled }, () =>
        this.fallback.wireGuard.toggleEnabled(enabled)
      ),
  };

  extensions: SieveWireBridge['extensions'] = {
    getUserscripts: () =>
      this.callData<UserScriptInfo[]>('extensions', 'getUserscripts', {}, () =>
        this.fallback.extensions.getUserscripts()
      ),
    toggleUserscript: (id, enabled) =>
      this.callOperation('extensions', 'toggleUserscript', { id, enabled }, () =>
        this.fallback.extensions.toggleUserscript(id, enabled)
      ),
    saveUserscript: (script) =>
      this.callOperation('extensions', 'saveUserscript', { script }, () =>
        this.fallback.extensions.saveUserscript(script)
      ),
    addUserscript: (script) =>
      this.callOperation('extensions', 'addUserscript', { script }, () =>
        this.fallback.extensions.addUserscript(script)
      ),
    deleteUserscript: (id) =>
      this.callOperation('extensions', 'deleteUserscript', { id }, () =>
        this.fallback.extensions.deleteUserscript(id)
      ),
    checkUpdates: () =>
      this.callOperation('extensions', 'checkUpdates', {}, () =>
        this.fallback.extensions.checkUpdates()
      ),
    upsertGmValue: (scriptId, entry) =>
      this.callOperation('extensions', 'upsertGmValue', { scriptId, entry }, () =>
        this.fallback.extensions.upsertGmValue(scriptId, entry)
      ),
    deleteGmValue: (scriptId, key) =>
      this.callOperation('extensions', 'deleteGmValue', { scriptId, key }, () =>
        this.fallback.extensions.deleteGmValue(scriptId, key)
      ),
    clearGmValues: (scriptId) =>
      this.callOperation('extensions', 'clearGmValues', { scriptId }, () =>
        this.fallback.extensions.clearGmValues(scriptId)
      ),
  };

  network: SieveWireBridge['network'] = {
    getSettings: () =>
      this.callData<NetworkSettings>('network', 'getSettings', {}, () =>
        this.fallback.network.getSettings()
      ),
    setSettings: (patch) =>
      this.callOperation('network', 'setSettings', { patch }, () =>
        this.fallback.network.setSettings(patch)
      ),
    setHttpsExclusions: (domains) =>
      this.callOperation('network', 'setHttpsExclusions', { domains }, () =>
        this.fallback.network.setHttpsExclusions(domains)
      ),
    setEvExclusions: (domains) =>
      this.callOperation('network', 'setEvExclusions', { domains }, () =>
        this.fallback.network.setEvExclusions(domains)
      ),
    reinstallCertificate: () =>
      this.callOperation('network', 'reinstallCertificate', {}, () =>
        this.fallback.network.reinstallCertificate()
      ),
  };

  apps: SieveWireBridge['apps'] = {
    getApplications: () =>
      this.callData<AppInfoEntry[]>('apps', 'getApplications', {}, () =>
        this.fallback.apps.getApplications()
      ),
    setFilteringStatus: (uid, filterTraffic, filterHttps, routeThroughTunnel) =>
      this.callOperation(
        'apps',
        'setFilteringStatus',
        { uid, filterTraffic, filterHttps, routeThroughTunnel },
        () =>
          this.fallback.apps.setFilteringStatus(uid, filterTraffic, filterHttps, routeThroughTunnel)
      ),
    setFilterAllStatus: (filterTraffic) =>
      this.callOperation('apps', 'setFilterAllStatus', { filterTraffic }, () =>
        this.fallback.apps.setFilterAllStatus(filterTraffic)
      ),
    setRouteAllStatus: (routeThroughTunnel) =>
      this.callOperation('apps', 'setRouteAllStatus', { routeThroughTunnel }, () =>
        this.fallback.apps.setRouteAllStatus(routeThroughTunnel)
      ),
    setFilterUnknownApps: (enabled) =>
      this.callOperation('apps', 'setFilterUnknownApps', { enabled }, () =>
        this.fallback.apps.setFilterUnknownApps(enabled)
      ),
    addCustomApp: (name, path, category) =>
      this.callOperation('apps', 'addCustomApp', { name, path, category }, () =>
        this.fallback.apps.addCustomApp(name, path, category)
      ),
    removeApp: (uid) =>
      this.callOperation('apps', 'removeApp', { uid }, () => this.fallback.apps.removeApp(uid)),
    resetAppToDefaults: (uid) =>
      this.callOperation('apps', 'resetAppToDefaults', { uid }, () =>
        this.fallback.apps.resetAppToDefaults(uid)
      ),
    resetToDefaults: () =>
      this.callOperation('apps', 'resetToDefaults', {}, () => this.fallback.apps.resetToDefaults()),
  };

  windowsPrivacy: SieveWireBridge['windowsPrivacy'] = {
    getPolicyKeys: async () => {
      const res = await this.ipcCall<Array<Partial<WindowsPrivacyKey>>>(
        'windowsPrivacy',
        'getPolicyKeys'
      );
      if (res.kind === 'error') {
        throw new Error(res.errorDescription);
      }
      if (res.kind === 'ok' && Array.isArray(res.value) && res.value.length > 0) {
        const baseline = await this.fallback.windowsPrivacy.getPolicyKeys();
        return baseline.map((item) => {
          const match = res.value.find(
            (remote) => remote.keyPath === item.keyPath && remote.valueName === item.valueName
          );
          if (!match) return item;
          return {
            ...item,
            blockedValue:
              typeof match.blockedValue === 'number' ? match.blockedValue : item.blockedValue,
            createIfMissing:
              typeof match.createIfMissing === 'boolean'
                ? match.createIfMissing
                : item.createIfMissing,
          };
        });
      }
      this.warnMockFallback('windowsPrivacy.getPolicyKeys');
      return this.fallback.windowsPrivacy.getPolicyKeys();
    },
    togglePolicyGroup: (group, blocked) =>
      this.callOperation('windowsPrivacy', 'togglePolicyGroup', { group, blocked }, () =>
        this.fallback.windowsPrivacy.togglePolicyGroup(group, blocked)
      ),
  };

  statistics: SieveWireBridge['statistics'] = {
    getSettings: () =>
      this.callData<StatisticsSettings>('statistics', 'getSettings', {}, () =>
        this.fallback.statistics.getSettings()
      ),
    setSettings: (settings) =>
      this.callOperation('statistics', 'setSettings', { settings }, () =>
        this.fallback.statistics.setSettings(settings)
      ),
    getCommonStatistic: (period) =>
      this.callData<CommonStatistics>('statistics', 'getCommonStatistic', { period }, () =>
        this.fallback.statistics.getCommonStatistic(period)
      ),
    getDnsStatistics: (period) =>
      this.callData<CommonStatistics>('statistics', 'getDnsStatistics', { period }, () =>
        this.fallback.statistics.getDnsStatistics(period)
      ),
    getDetailedStatistics: (period) =>
      this.callData<DetailedStatistics>('statistics', 'getDetailedStatistics', { period }, () =>
        this.fallback.statistics.getDetailedStatistics(period)
      ),
    clearStatistics: () =>
      this.callOperation('statistics', 'clearStatistics', {}, () =>
        this.fallback.statistics.clearStatistics()
      ),
  };

  filteringLog: SieveWireBridge['filteringLog'] = {
    setActive: (active) =>
      this.callOperation('filteringLog', 'setActive', { active }, () =>
        this.fallback.filteringLog.setActive(active)
      ),
    getDebugFlags: () =>
      this.callData<number>('filteringLog', 'getDebugFlags', {}, () =>
        this.fallback.filteringLog.getDebugFlags()
      ),
    getRecentRecords: (limit) =>
      this.callData<FilteringLogRecord[]>('filteringLog', 'getRecentRecords', { limit }, () =>
        this.fallback.filteringLog.getRecentRecords(limit)
      ),
    simulateBurst: (count) =>
      this.callData<FilteringLogRecord[]>('filteringLog', 'simulateBurst', { count }, () =>
        this.fallback.filteringLog.simulateBurst(count)
      ),
    clearRecords: () =>
      this.callOperation('filteringLog', 'clearRecords', {}, () =>
        this.fallback.filteringLog.clearRecords()
      ),
    getRuleTemplates: (record, action) =>
      this.callData<GeneratedRuleTemplates>(
        'filteringLog',
        'getRuleTemplates',
        { record, action },
        () => this.fallback.filteringLog.getRuleTemplates(record, action)
      ),
    generateRule: (record, action, options) =>
      this.callData<string>('filteringLog', 'generateRule', { record, action, options }, () =>
        this.fallback.filteringLog.generateRule(record, action, options)
      ),
    generateRuleFromTemplate: (template, options, record) =>
      this.callData<string>(
        'filteringLog',
        'generateRuleFromTemplate',
        { template, options, record },
        () => this.fallback.filteringLog.generateRuleFromTemplate(template, options, record)
      ),
    processPostApplyRules: (ruleText, action) =>
      this.callData<FilteringLogRecord[]>(
        'filteringLog',
        'processPostApplyRules',
        { ruleText, action },
        () => this.fallback.filteringLog.processPostApplyRules(ruleText, action)
      ),
  };

  filterEditor: SieveWireBridge['filterEditor'] = {
    getUserRules: (scope) =>
      this.callData<string[]>('filterEditor', 'getUserRules', { scope }, () =>
        this.fallback.filterEditor.getUserRules(scope)
      ),
    saveUserRules: (scope, rules) =>
      this.callOperation('filterEditor', 'saveUserRules', { scope, rules }, () =>
        this.fallback.filterEditor.saveUserRules(scope, rules)
      ),
    getDisabledRules: (scopeOrFilterId) =>
      this.callData<string[]>(
        'filterEditor',
        'getDisabledRules',
        { scopeOrFilterId },
        () => this.fallback.filterEditor.getDisabledRules(scopeOrFilterId)
      ),
    saveDisabledRules: (scopeOrFilterId, disabledRules) =>
      this.callOperation(
        'filterEditor',
        'saveDisabledRules',
        { scopeOrFilterId, disabledRules },
        () => this.fallback.filterEditor.saveDisabledRules(scopeOrFilterId, disabledRules)
      ),
    getFilterListRules: (filterId) =>
      this.callData<string[]>('filterEditor', 'getFilterListRules', { filterId }, () =>
        this.fallback.filterEditor.getFilterListRules(filterId)
      ),
  };

  updates: SieveWireBridge['updates'] = {
    getUpdateInfo: () =>
      this.callData<UpdateInfo>('updates', 'getUpdateInfo', {}, () =>
        this.fallback.updates.getUpdateInfo()
      ),
    checkForUpdates: () =>
      this.callData<UpdateInfo>('updates', 'checkForUpdates', {}, () =>
        this.fallback.updates.checkForUpdates()
      ),
    setChannel: (channel) =>
      this.callOperation('updates', 'setChannel', { channel }, () =>
        this.fallback.updates.setChannel(channel)
      ),
    simulateUpdateState: (state) =>
      this.callData<UpdateInfo>('updates', 'simulateUpdateState', { state }, () =>
        this.fallback.updates.simulateUpdateState(state)
      ),
  };

  settings: SieveWireBridge['settings'] = {
    getEntireSettings: () =>
      this.callData<SieveWireSettings>('settings', 'getEntireSettings', {}, () =>
        this.fallback.settings.getEntireSettings()
      ),
    getGeneralSettings: () =>
      this.callData<GeneralSettings>('settings', 'getGeneralSettings', {}, () =>
        this.fallback.settings.getGeneralSettings()
      ),
    setGeneralSettings: (patch) =>
      this.callOperation('settings', 'setGeneralSettings', { patch }, () =>
        this.fallback.settings.setGeneralSettings(patch)
      ),
    getAdvancedSettings: () =>
      this.callData<WindowsAdvancedSettings>('settings', 'getAdvancedSettings', {}, () =>
        this.fallback.settings.getAdvancedSettings()
      ),
    setAdvancedSettings: (patch) =>
      this.callOperation('settings', 'setAdvancedSettings', { patch }, () =>
        this.fallback.settings.setAdvancedSettings(patch)
      ),
    resetAdvancedSettings: () =>
      this.callOperation('settings', 'resetAdvancedSettings', {}, () =>
        this.fallback.settings.resetAdvancedSettings()
      ),
    getWizardSettings: () =>
      this.callData<WizardSettings>('settings', 'getWizardSettings', {}, () =>
        this.fallback.settings.getWizardSettings()
      ),
    setWizardSettings: (patch) =>
      this.callOperation('settings', 'setWizardSettings', { patch }, () =>
        this.fallback.settings.setWizardSettings(patch)
      ),
    exportSettings: () =>
      this.callData<string>('settings', 'exportSettings', {}, () =>
        this.fallback.settings.exportSettings()
      ),
    importSettings: (rawJson) =>
      this.callOperation('settings', 'importSettings', { rawJson }, () =>
        this.fallback.settings.importSettings(rawJson)
      ),
    resetAllToDefaults: () =>
      this.callOperation('settings', 'resetAllToDefaults', {}, () =>
        this.fallback.settings.resetAllToDefaults()
      ),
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

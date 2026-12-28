import { SieveWireBridge } from './bridge';
import { MockSieveWireBridge } from './mockBridge';
import {
  OperationResult,
  ProtectionState,
  ServiceEvent,
  WindowsPrivacyKey,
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
 * Gracefully falls back to `MockSieveWireBridge` when a method is not yet served
 * by the daemon or when the service pipe is offline.
 */
export class TauriSieveWireBridge implements SieveWireBridge {
  readonly mode = 'tauri-ipc' as const;
  private readonly fallback = new MockSieveWireBridge();
  private nextId = 1;
  private readonly listeners = new Set<(event: ServiceEvent) => void>();
  private eventPollTimer: ReturnType<typeof setInterval> | null = null;
  private subscriberId: number | null = null;
  private unsubscribeFallback: (() => void) | null = null;

  constructor() {
    this.unsubscribeFallback = this.fallback.events.subscribe((event) => {
      this.dispatchLocalEvent(event);
    });
    void this.startEventPolling();
  }

  private async ipcCall<T>(
    service: string,
    method: string,
    params: Record<string, unknown> = {}
  ): Promise<{ available: true; value: T } | { available: false }> {
    const invoke = getTauriInvoke();
    if (!invoke) return { available: false };

    const request: IpcRequestEnvelope = {
      id: this.nextId++,
      service,
      method,
      params,
    };

    try {
      const response = await invoke<IpcResponseEnvelope>('ipc_call', { request });
      if (!response || !response.ok) {
        if (response?.errorCode === -32601) {
          return { available: false };
        }
        return { available: false };
      }
      return { available: true, value: response.result as T };
    } catch {
      return { available: false };
    }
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
    if (!sub.available || typeof sub.value?.subscriberId !== 'number') {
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
    if (!polled.available || !Array.isArray(polled.value)) return;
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

  protection: SieveWireBridge['protection'] = {
    getState: async () => {
      const res = await this.ipcCall<ProtectionState>('protection', 'getState');
      if (res.available) return res.value;
      return this.fallback.protection.getState();
    },
    start: async () => {
      const res = await this.ipcCall<OperationResult>('protection', 'start');
      if (res.available) {
        await this.setTrayState('working');
        return this.toOperationResult(res.value);
      }
      return this.fallback.protection.start();
    },
    stop: async () => {
      const res = await this.ipcCall<OperationResult>('protection', 'stop');
      if (res.available) {
        await this.setTrayState('paused');
        return this.toOperationResult(res.value);
      }
      return this.fallback.protection.stop();
    },
    restart: async () => {
      const res = await this.ipcCall<OperationResult>('protection', 'restart');
      if (res.available) {
        await this.setTrayState('working');
        return this.toOperationResult(res.value);
      }
      return this.fallback.protection.restart();
    },
    repair: async () => this.fallback.protection.repair(),
    setInterceptionMode: async (mode) => this.fallback.protection.setInterceptionMode(mode),
  };

  adBlocking: SieveWireBridge['adBlocking'] = this.fallback.adBlocking;
  regionalFilters: SieveWireBridge['regionalFilters'] = this.fallback.regionalFilters;
  annoyances: SieveWireBridge['annoyances'] = this.fallback.annoyances;
  browsingSecurity: SieveWireBridge['browsingSecurity'] = this.fallback.browsingSecurity;
  parentalControl: SieveWireBridge['parentalControl'] = this.fallback.parentalControl;
  tracking: SieveWireBridge['tracking'] = this.fallback.tracking;
  dns: SieveWireBridge['dns'] = this.fallback.dns;
  antiDpi: SieveWireBridge['antiDpi'] = this.fallback.antiDpi;
  wireGuard: SieveWireBridge['wireGuard'] = this.fallback.wireGuard;
  extensions: SieveWireBridge['extensions'] = this.fallback.extensions;
  network: SieveWireBridge['network'] = this.fallback.network;
  apps: SieveWireBridge['apps'] = this.fallback.apps;

  windowsPrivacy: SieveWireBridge['windowsPrivacy'] = {
    getPolicyKeys: async () => {
      const res = await this.ipcCall<Array<Partial<WindowsPrivacyKey>>>(
        'windowsPrivacy',
        'getPolicyKeys'
      );
      if (res.available && Array.isArray(res.value) && res.value.length > 0) {
        const baseline = await this.fallback.windowsPrivacy.getPolicyKeys();
        return baseline.map((item) => {
          const match = res.value.find(
            (remote) =>
              remote.keyPath === item.keyPath && remote.valueName === item.valueName
          );
          if (!match) return item;
          return {
            ...item,
            blockedValue:
              typeof match.blockedValue === 'number'
                ? match.blockedValue
                : item.blockedValue,
            createIfMissing:
              typeof match.createIfMissing === 'boolean'
                ? match.createIfMissing
                : item.createIfMissing,
          };
        });
      }
      return this.fallback.windowsPrivacy.getPolicyKeys();
    },
    togglePolicyGroup: async (group, blocked) =>
      this.fallback.windowsPrivacy.togglePolicyGroup(group, blocked),
  };

  statistics: SieveWireBridge['statistics'] = this.fallback.statistics;
  filteringLog: SieveWireBridge['filteringLog'] = this.fallback.filteringLog;
  filterEditor: SieveWireBridge['filterEditor'] = this.fallback.filterEditor;
  updates: SieveWireBridge['updates'] = this.fallback.updates;
  settings: SieveWireBridge['settings'] = this.fallback.settings;

  events: SieveWireBridge['events'] = {
    subscribe: (listener) => {
      this.listeners.add(listener);
      return () => {
        this.listeners.delete(listener);
      };
    },
  };
}

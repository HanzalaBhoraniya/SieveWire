import { ArrowRight, Globe, Layers, Lock, Shield, ShieldOff } from 'lucide-react';
import { ProtectionState, RouteName } from '../contracts';
import { useAppStore } from '../store/useAppStore';

export function HomeView() {
  const {
    protectionState,
    settings,
    stats,
    toggleProtection,
    setInterceptionMode,
    toggleWireGuard,
    navigate,
  } = useAppStore();

  const isActive = protectionState === ProtectionState.Filter;
  const blockedToday =
    (stats?.blockedAds ?? 0) + (stats?.blockedTrackers ?? 0) + (stats?.blockedDns ?? 0);
  const mode = settings?.networkSettings.filteringMode ?? 'Wintun';
  const tunnelEnabled = settings?.wireGuardSettings.enabled ?? false;
  const dnsServer = settings?.dnsSettings.selectedDnsServer;
  const enabledListCount = settings?.filterLists.filter((f) => f.enabled).length ?? 0;

  return (
    <div className="space-y-6">
      {/* Master Protection Control */}
      <section className="rounded-xl p-6 sm:p-7 sw-panel">
        <div className="flex flex-col gap-5 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-start gap-4">
            <div
              className={`flex h-12 w-12 shrink-0 items-center justify-center rounded-xl transition-colors ${
                isActive
                  ? 'bg-emerald-50 text-emerald-600 dark:bg-emerald-950/60 dark:text-emerald-400'
                  : 'bg-slate-100 text-slate-500 dark:bg-slate-800 dark:text-slate-400'
              }`}
            >
              {isActive ? <Shield className="h-6 w-6" /> : <ShieldOff className="h-6 w-6" />}
            </div>
            <div>
              <h2 className="text-lg font-semibold tracking-tight">
                {isActive ? 'Protection is active' : 'Protection is stopped'}
              </h2>
              <p className="mt-1 text-sm sw-muted">
                State: <span className="font-mono text-xs">{protectionState}</span>
                <span className="mx-2" aria-hidden="true">·</span>
                {enabledListCount} active lists
                <span className="mx-2" aria-hidden="true">·</span>
                Persisted via MockSieveWireBridge
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={() => toggleProtection()}
            className={`inline-flex h-10 shrink-0 items-center justify-center rounded-lg px-5 text-sm font-semibold transition-colors whitespace-nowrap ${
              isActive
                ? 'bg-slate-900 text-white hover:bg-slate-800 dark:bg-slate-100 dark:text-slate-950 dark:hover:bg-white'
                : 'bg-blue-600 text-white hover:bg-blue-700'
            }`}
          >
            {isActive ? 'Stop Protection' : 'Start Protection'}
          </button>
        </div>
      </section>

      {/* Live Status Grid */}
      <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {/* Blocked Today */}
        <div className="flex flex-col justify-between rounded-xl p-5 sw-panel">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium sw-muted">Blocked today</span>
            <Shield className="h-4 w-4 sw-muted" />
          </div>
          <div className="mt-4">
            <p className="font-mono text-2xl font-semibold tabular-nums">
              {blockedToday.toLocaleString()}
            </p>
            <p className="mt-1 text-xs sw-muted tabular-nums">
              {stats?.blockedAds ?? 0} ads · {stats?.blockedTrackers ?? 0} trackers · {stats?.blockedDns ?? 0} DNS
            </p>
          </div>
        </div>

        {/* Active DNS */}
        <div className="flex flex-col justify-between rounded-xl p-5 sw-panel">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium sw-muted">Active DNS</span>
            <Globe className="h-4 w-4 sw-muted" />
          </div>
          <div className="mt-4">
            <p className="truncate text-base font-semibold">
              {dnsServer?.name ?? 'System Default'}
            </p>
            <p className="mt-1 truncate font-mono text-xs sw-muted">
              {dnsServer?.protocol ?? 'System'}
              {dnsServer?.latencyMs ? ` · ${dnsServer.latencyMs} ms` : ''}
            </p>
          </div>
        </div>

        {/* Interception Mode */}
        <div className="flex flex-col justify-between rounded-xl p-5 sw-panel">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium sw-muted">Interception mode</span>
            <Layers className="h-4 w-4 sw-muted" />
          </div>
          <div className="mt-4">
            <div
              className="flex rounded-md p-0.5"
              style={{ backgroundColor: 'var(--sw-surface-muted)' }}
            >
              {(['Wintun', 'SystemProxy'] as const).map((m) => (
                <button
                  key={m}
                  type="button"
                  onClick={() => setInterceptionMode(m)}
                  className={`flex-1 rounded py-1 text-xs font-medium transition-colors whitespace-nowrap ${
                    mode === m
                      ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-900 dark:text-slate-100'
                      : 'text-slate-500 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  {m === 'Wintun' ? 'Wintun' : 'System Proxy'}
                </button>
              ))}
            </div>
            <p className="mt-2 text-xs sw-muted">
              {mode === 'Wintun' ? 'Virtual TUN capture' : 'Zero-driver proxy fallback'}
            </p>
          </div>
        </div>

        {/* WireGuard Tunnel */}
        <div className="flex flex-col justify-between rounded-xl p-5 sw-panel">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium sw-muted">WireGuard tunnel</span>
            <Lock className="h-4 w-4 sw-muted" />
          </div>
          <div className="mt-4 flex items-end justify-between gap-2">
            <div className="min-w-0">
              <p className="text-base font-semibold">
                {tunnelEnabled ? 'Connected' : 'Standby'}
              </p>
              <p className="mt-1 truncate font-mono text-xs sw-muted">
                {settings?.wireGuardSettings.endpoint ?? 'Not configured'}
              </p>
            </div>
            <button
              type="button"
              onClick={() => toggleWireGuard()}
              className={`shrink-0 rounded-md px-2.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                tunnelEnabled
                  ? 'bg-emerald-600 text-white hover:bg-emerald-700'
                  : 'border hover:bg-slate-100 dark:hover:bg-slate-800'
              }`}
              style={tunnelEnabled ? undefined : { borderColor: 'var(--sw-border)' }}
            >
              {tunnelEnabled ? 'Disable' : 'Enable'}
            </button>
          </div>
        </div>
      </section>

      {/* Quick Navigation Directory */}
      <section className="rounded-xl sw-panel overflow-hidden">
        <div className="px-6 py-4" style={{ borderBottom: '1px solid var(--sw-border)' }}>
          <h3 className="text-sm font-semibold">Workspace routes</h3>
          <p className="mt-0.5 text-xs sw-muted">
            Phase 1 shell routes wired to typed <code className="font-mono">SieveWireBridge</code> contracts.
          </p>
        </div>
        <div className="grid grid-cols-1 divide-y sm:grid-cols-2 sm:divide-y-0 lg:grid-cols-3" style={{ borderColor: 'var(--sw-border-subtle)' }}>
          {[
            { route: RouteName.ProtectionAdBlocking, title: 'Ad Blocking', meta: 'IAdblockingSettingsService' },
            { route: RouteName.ProtectionTrackingProtection, title: 'Tracking Protection', meta: 'ITrackingProtectionSettingsService' },
            { route: RouteName.ProtectionDnsProtection, title: 'DNS Protection', meta: 'IDnsProtectionSettingsService' },
            { route: RouteName.ProtectionTunnel, title: 'WireGuard Tunnel', meta: 'IWireGuardTunnelService' },
            { route: RouteName.FilteringLog, title: 'Filtering Log', meta: 'IFilteringLogService' },
            { route: RouteName.SettingsWindowsPrivacy, title: 'Windows Privacy (8 HKLM)', meta: 'IWindowsPrivacyService' },
          ].map((item, idx) => (
            <button
              key={item.route}
              type="button"
              onClick={() => navigate(item.route)}
              className={`group flex items-center justify-between gap-3 px-6 py-4 text-start transition-colors hover:bg-slate-50 dark:hover:bg-slate-800/40 ${
                idx >= 3 ? 'lg:border-t' : ''
              } ${idx >= 2 ? 'sm:border-t lg:border-t' : ''}`}
              style={{ borderColor: 'var(--sw-border-subtle)' }}
            >
              <div className="min-w-0">
                <p className="text-sm font-medium group-hover:text-blue-600 dark:group-hover:text-blue-400">
                  {item.title}
                </p>
                <p className="mt-0.5 truncate font-mono text-[11px] sw-muted">{item.meta}</p>
              </div>
              <ArrowRight className="h-4 w-4 shrink-0 sw-muted transition-transform group-hover:translate-x-0.5" />
            </button>
          ))}
        </div>
      </section>
    </div>
  );
}

import { useEffect, useState } from 'react';
import { ArrowRight, Globe, Layers, Lock, Shield, ShieldOff, Sparkles, X } from 'lucide-react';
import { Area, AreaChart, ResponsiveContainer } from 'recharts';
import {
  type DetailedStatistics,
  Period,
  ProtectionState,
  RouteName,
  WizardRouteName,
  sieveWireBridge,
} from '../contracts';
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
    setWizardOpen,
  } = useAppStore();

  const isActive = protectionState === ProtectionState.Filter;
  const blockedToday =
    (stats?.blockedAds ?? 0) + (stats?.blockedTrackers ?? 0) + (stats?.blockedDns ?? 0);
  const mode = settings?.networkSettings.filteringMode ?? 'Wintun';
  const tunnelEnabled = settings?.wireGuardSettings.enabled ?? false;
  const hasWgKey = settings?.wireGuardSettings.hasPrivateKey ?? false;
  const dnsServer = settings?.dnsSettings.selectedDnsServer;
  const enabledListCount = settings?.filterLists.filter((f) => f.enabled).length ?? 0;
  const showWizardBanner = settings?.wizardSettings.isWizardNeeded ?? false;
  const [dailyStats, setDailyStats] = useState<DetailedStatistics | null>(null);
  const [isToggling, setIsToggling] = useState(false);

  const handleToggleProtection = async () => {
    if (isToggling) return;
    setIsToggling(true);
    try {
      await toggleProtection();
    } finally {
      setIsToggling(false);
    }
  };

  useEffect(() => {
    let active = true;
    void sieveWireBridge.statistics.getDetailedStatistics(Period.Day).then((data) => {
      if (active) setDailyStats(data);
    });
    return () => {
      active = false;
    };
  }, [stats?.blockedAds, stats?.blockedTrackers, stats?.blockedDns]);

  return (
    <div className="space-y-6">
      {showWizardBanner && (
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-xl border border-[var(--sw-border)] bg-[var(--sw-surface)] px-4 py-3">
          <div className="flex items-center gap-3 min-w-0">
            <Sparkles className="w-4 h-4 shrink-0 text-[var(--sw-accent)]" />
            <div className="text-xs text-[var(--sw-ink)] leading-snug">
              <span className="font-semibold">First-time setup available.</span>{' '}
              <span className="text-[var(--sw-ink-muted)]">
                Walk through the 8-step wizard to review ad, tracker, security, and HTTPS defaults.
              </span>
            </div>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setWizardOpen(true)}
              className="px-3 py-1.5 rounded-lg text-xs font-medium bg-[var(--sw-accent)] text-white cursor-pointer"
            >
              Launch Wizard
            </button>
            <button
              type="button"
              onClick={() =>
                void sieveWireBridge.settings.setWizardSettings({
                  isWizardNeeded: false,
                  lastCompletedStep: WizardRouteName.Finish,
                })
              }
              className="p-1.5 rounded-lg text-[var(--sw-ink-muted)] hover:text-[var(--sw-ink)] cursor-pointer"
              aria-label="Dismiss setup banner"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      )}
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
                {sieveWireBridge.mode === 'tauri-ipc'
                  ? 'Connected via Tauri IPC'
                  : 'Demo mode (MockSieveWireBridge)'}
              </p>
            </div>
          </div>

          <button
            type="button"
            disabled={isToggling}
            onClick={() => void handleToggleProtection()}
            className={`inline-flex h-10 shrink-0 items-center justify-center rounded-lg px-5 text-sm font-semibold transition-colors whitespace-nowrap disabled:opacity-60 disabled:cursor-not-allowed ${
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
        <button
          type="button"
          onClick={() => navigate(RouteName.Statistics)}
          className="group flex flex-col justify-between rounded-xl p-5 text-start transition-colors hover:border-[var(--sw-accent)] sw-panel cursor-pointer"
        >
          <div className="flex w-full items-center justify-between">
            <span className="text-xs font-medium sw-muted">Blocked today</span>
            <span className="font-mono text-[11px] font-medium text-emerald-600 dark:text-emerald-400 tabular-nums">
              {dailyStats ? `${dailyStats.blockRatioPct.toFixed(1)}% ratio` : 'View stats'}
            </span>
          </div>
          <div className="mt-3 w-full">
            <div className="flex items-end justify-between gap-3">
              <p className="text-2xl font-semibold tabular-nums tracking-tight leading-none">
                {blockedToday.toLocaleString()}
              </p>
              {dailyStats && dailyStats.timeSeries.length > 1 && (
                <div className="h-9 w-20 shrink-0" aria-hidden="true">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={dailyStats.timeSeries} margin={{ top: 2, right: 0, bottom: 0, left: 0 }}>
                      <defs>
                        <linearGradient id="swHomeSpark" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="0%" stopColor="var(--sw-accent)" stopOpacity={0.32} />
                          <stop offset="100%" stopColor="var(--sw-accent)" stopOpacity={0.02} />
                        </linearGradient>
                      </defs>
                      <Area
                        type="monotone"
                        dataKey="blocked"
                        stroke="var(--sw-accent)"
                        strokeWidth={1.75}
                        fill="url(#swHomeSpark)"
                        isAnimationActive={false}
                      />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              )}
            </div>
            <p className="mt-2 text-xs sw-muted tabular-nums whitespace-nowrap">
              {stats?.blockedAds ?? 0} ads · {stats?.blockedTrackers ?? 0} trk · {stats?.blockedDns ?? 0} DNS
            </p>
          </div>
        </button>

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
          <div className="mt-4 w-full">
            <div className="flex items-center justify-between gap-2">
              <p className="text-base font-semibold">
                {tunnelEnabled ? 'Connected' : 'Standby'}
              </p>
              <button
                type="button"
                onClick={() => {
                  if (!tunnelEnabled && !hasWgKey) {
                    navigate(RouteName.ProtectionTunnel);
                  } else {
                    void toggleWireGuard();
                  }
                }}
                className={`shrink-0 rounded-md px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                  tunnelEnabled
                    ? 'bg-emerald-600 text-white hover:bg-emerald-700'
                    : 'border hover:bg-slate-100 dark:hover:bg-slate-800'
                }`}
                style={tunnelEnabled ? undefined : { borderColor: 'var(--sw-border)' }}
              >
                {tunnelEnabled ? 'Disable' : hasWgKey ? 'Enable' : 'Configure'}
              </button>
            </div>
            <p className="mt-1.5 truncate font-mono text-xs sw-muted" title={settings?.wireGuardSettings.endpoint ?? undefined}>
              {settings?.wireGuardSettings.endpoint || 'No endpoint configured'}
            </p>
          </div>
        </div>
      </section>

      {/* Quick Navigation Directory */}
      <section className="rounded-xl sw-panel overflow-hidden">
        <div className="px-6 py-4" style={{ borderBottom: '1px solid var(--sw-border)' }}>
          <h3 className="text-sm font-semibold">Workspace routes</h3>
          <p className="mt-0.5 text-xs sw-muted">
            Core privacy, DNS, WireGuard, and Windows policy modules wired to <code className="font-mono">SieveWireBridge</code>.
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

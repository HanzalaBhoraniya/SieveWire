import { useMemo, useState } from 'react';
import {
  ArrowLeft,
  ArrowRight,
  Plus,
  RotateCcw,
  Search,
  Trash2,
} from 'lucide-react';
import { AppInfoEntry, RouteName, sieveWireBridge } from '../../contracts';
import { useAppStore } from '../../store/useAppStore';
import {
  ConfirmDialog,
  InlineBanner,
  PageHeader,
  SectionCard,
  SettingRow,
  Switch,
} from '../shared/Controls';

export function AppsManagementView({ route }: { route: RouteName }) {
  const settings = useAppStore((s) => s.settings);
  const navigate = useAppStore((s) => s.navigate);
  const selectedAppUid = useAppStore((s) => s.selectedAppUid);
  const setSelectedAppUid = useAppStore((s) => s.setSelectedAppUid);

  const [search, setSearch] = useState('');
  const [banner, setBanner] = useState<{ tone: 'error' | 'success' | 'info'; msg: string } | null>(null);
  const [addModalOpen, setAddModalOpen] = useState(false);
  const [resetConfirmOpen, setResetConfirmOpen] = useState(false);

  const [appName, setAppName] = useState('');
  const [appPath, setAppPath] = useState('');
  const [appCategory, setAppCategory] = useState<AppInfoEntry['category']>('Dev Tool');
  const [addError, setAddError] = useState<string | null>(null);

  const filteredApps = useMemo(() => {
    if (!settings) return [];
    const q = search.trim().toLowerCase();
    if (!q) return settings.apps;
    return settings.apps.filter(
      (a) =>
        a.name.toLowerCase().includes(q) ||
        a.executable.toLowerCase().includes(q) ||
        a.category.toLowerCase().includes(q) ||
        a.path.toLowerCase().includes(q)
    );
  }, [settings, search]);

  if (!settings) return null;

  const updateApp = async (
    app: AppInfoEntry,
    patch: Partial<Pick<AppInfoEntry, 'filterTraffic' | 'filterHttps' | 'routeThroughTunnel'>>
  ) => {
    const nextFilter = patch.filterTraffic ?? app.filterTraffic;
    const nextHttps = nextFilter ? patch.filterHttps ?? app.filterHttps : false;
    const nextRoute = patch.routeThroughTunnel ?? app.routeThroughTunnel;
    const res = await sieveWireBridge.apps.setFilteringStatus(app.uid, nextFilter, nextHttps, nextRoute);
    if (res.errorCode !== 0) setBanner({ tone: 'error', msg: res.errorDescription });
  };

  // --- SEPARATE APP DETAIL ---
  if (route === RouteName.AppsManagementSeparateApp) {
    const app = settings.apps.find((a) => a.uid === selectedAppUid) ?? settings.apps[0];
    if (!app) return null;

    return (
      <div className="space-y-5">
        <PageHeader
          title={app.name}
          subtitle={`${app.executable} · ${app.category}${app.isStoreApp ? ' · UWP / Store App' : ''}`}
          actions={
            <>
              <button
                type="button"
                onClick={() => navigate(RouteName.AppsManagement)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] cursor-pointer"
              >
                <ArrowLeft className="w-3.5 h-3.5" />
                All Apps
              </button>
              {!app.isUserAdded && (
                <button
                  type="button"
                  onClick={() =>
                    void sieveWireBridge.apps.resetAppToDefaults(app.uid).then(() =>
                      setBanner({ tone: 'success', msg: `${app.name} reset to defaults.` })
                    )
                  }
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] cursor-pointer"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                  Reset App
                </button>
              )}
            </>
          }
        />

        {banner && <InlineBanner tone={banner.tone} message={banner.msg} onDismiss={() => setBanner(null)} />}
        {app.note && <InlineBanner tone="info" message={app.note} />}

        <SectionCard title="Executable Path">
          <div className="text-xs font-mono text-[var(--sw-ink)] break-all bg-[var(--sw-canvas)] p-3 rounded-lg border border-[var(--sw-border-subtle)]">
            {app.path}
          </div>
        </SectionCard>

        <SectionCard title="Per-Application Rules">
          <SettingRow
            title="Filter traffic"
            description="Routes this app's HTTP/DNS connections through SieveWire filtering."
            control={
              <Switch
                checked={app.filterTraffic}
                onChange={(v) => void updateApp(app, { filterTraffic: v })}
              />
            }
          />
          <SettingRow
            title="HTTPS filtering"
            description="Inspects TLS streams for this app using the local per-install Root CA."
            control={
              <Switch
                checked={app.filterHttps}
                disabled={!app.filterTraffic}
                onChange={(v) => void updateApp(app, { filterHttps: v })}
              />
            }
          />
          <SettingRow
            title="Route through WireGuard tunnel"
            description="Includes this application inside the boringtun split-tunnel route set."
            control={
              <Switch
                checked={app.routeThroughTunnel}
                onChange={(v) => void updateApp(app, { routeThroughTunnel: v })}
              />
            }
          />
        </SectionCard>

        {app.isUserAdded && (
          <div className="flex justify-end">
            <button
              type="button"
              onClick={() =>
                void sieveWireBridge.apps.removeApp(app.uid).then(() => {
                  setSelectedAppUid(null);
                  navigate(RouteName.AppsManagement);
                })
              }
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium text-red-600 dark:text-red-400 border border-red-500/30 hover:bg-red-500/10 cursor-pointer"
            >
              <Trash2 className="w-3.5 h-3.5" />
              Remove Custom App
            </button>
          </div>
        )}
      </div>
    );
  }

  // --- APPS LIST ---
  const handleAddApp = async () => {
    const res = await sieveWireBridge.apps.addCustomApp(appName, appPath, appCategory);
    if (res.errorCode !== 0) {
      setAddError(res.errorDescription);
      return;
    }
    setAddError(null);
    setAppName('');
    setAppPath('');
    setAddModalOpen(false);
    setBanner({ tone: 'success', msg: 'Custom application added to management list.' });
  };

  return (
    <div className="space-y-5">
      <PageHeader
        title="Apps Management"
        subtitle="Control filtering, HTTPS inspection, and WireGuard split-tunnel routing per Windows application."
        actions={
          <>
            <button
              type="button"
              onClick={() => setResetConfirmOpen(true)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] cursor-pointer"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              Reset All
            </button>
            <button
              type="button"
              onClick={() => {
                setAddError(null);
                setAddModalOpen(true);
              }}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-[var(--sw-accent)] text-white cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" />
              Add Custom App
            </button>
          </>
        }
      />

      {banner && <InlineBanner tone={banner.tone} message={banner.msg} onDismiss={() => setBanner(null)} />}

      <SectionCard>
        <SettingRow
          title="Filter unknown apps by default"
          description="Automatically intercepts newly discovered executables unless explicitly bypassed."
          control={
            <Switch
              checked={settings.filterUnknownAppsByDefault}
              onChange={(v) => void sieveWireBridge.apps.setFilterUnknownApps(v)}
            />
          }
        />
      </SectionCard>

      <div className="flex items-center justify-between gap-3 flex-wrap">
        <div className="relative flex-1 max-w-sm">
          <Search className="w-3.5 h-3.5 absolute start-3 top-1/2 -translate-y-1/2 text-[var(--sw-ink-muted)]" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search apps, executable, or path..."
            className="w-full ps-9 pe-3 py-1.5 rounded-lg text-sm border border-[var(--sw-border)] bg-[var(--sw-surface)] text-[var(--sw-ink)]"
          />
        </div>
        <span className="text-xs text-[var(--sw-ink-muted)] tabular-nums">
          {filteredApps.length} application{filteredApps.length === 1 ? '' : 's'}
        </span>
      </div>

      <div className="rounded-xl border border-[var(--sw-border)] bg-[var(--sw-surface)] overflow-x-auto">
        <table className="w-full text-start border-collapse min-w-[680px]">
          <thead>
            <tr className="border-b border-[var(--sw-border-subtle)] bg-[var(--sw-surface-muted)] text-[11px] font-medium text-[var(--sw-ink-muted)]">
              <th className="py-2.5 px-4 text-start">Application</th>
              <th className="py-2.5 px-3 text-center">Filter Traffic</th>
              <th className="py-2.5 px-3 text-center">HTTPS Filtering</th>
              <th className="py-2.5 px-3 text-center">Route Tunnel</th>
              <th className="py-2.5 px-4 text-end">Details</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[var(--sw-border-subtle)]">
            {filteredApps.map((app) => (
              <tr key={app.uid} className="hover:bg-[var(--sw-canvas)]/60 transition-colors">
                <td className="py-3 px-4">
                  <div className="flex items-center gap-2">
                    <span className="text-sm font-medium text-[var(--sw-ink)]">{app.name}</span>
                    {app.isStoreApp && (
                      <span className="text-[10px] font-mono text-[var(--sw-ink-muted)]">UWP</span>
                    )}
                  </div>
                  <div className="text-xs font-mono text-[var(--sw-ink-muted)] mt-0.5 truncate max-w-md">
                    {app.executable} · {app.category}
                  </div>
                  {app.note && (
                    <div className="text-[11px] text-amber-700 dark:text-amber-300 mt-0.5">{app.note}</div>
                  )}
                </td>
                <td className="py-3 px-3 text-center">
                  <div className="inline-flex">
                    <Switch
                      checked={app.filterTraffic}
                      label={`Filter traffic for ${app.name}`}
                      onChange={(v) => void updateApp(app, { filterTraffic: v })}
                    />
                  </div>
                </td>
                <td className="py-3 px-3 text-center">
                  <div className="inline-flex">
                    <Switch
                      checked={app.filterHttps}
                      disabled={!app.filterTraffic}
                      label={`HTTPS filtering for ${app.name}`}
                      onChange={(v) => void updateApp(app, { filterHttps: v })}
                    />
                  </div>
                </td>
                <td className="py-3 px-3 text-center">
                  <div className="inline-flex">
                    <Switch
                      checked={app.routeThroughTunnel}
                      label={`Route ${app.name} through tunnel`}
                      onChange={(v) => void updateApp(app, { routeThroughTunnel: v })}
                    />
                  </div>
                </td>
                <td className="py-3 px-4 text-end">
                  <button
                    type="button"
                    onClick={() => {
                      setSelectedAppUid(app.uid);
                      navigate(RouteName.AppsManagementSeparateApp);
                    }}
                    className="inline-flex items-center gap-1 text-xs font-medium text-[var(--sw-accent)] hover:underline cursor-pointer"
                  >
                    Manage
                    <ArrowRight className="w-3 h-3" />
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <ConfirmDialog
        open={resetConfirmOpen}
        title="Reset all app rules to defaults?"
        description="Restores default filtering, HTTPS inspection, and tunnel routing flags across all built-in apps. Custom added apps will be removed."
        confirmLabel="Reset All"
        destructive
        onCancel={() => setResetConfirmOpen(false)}
        onConfirm={() => {
          setResetConfirmOpen(false);
          void sieveWireBridge.apps.resetToDefaults().then(() =>
            setBanner({ tone: 'success', msg: 'All application rules restored to defaults.' })
          );
        }}
      />

      {addModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/50 backdrop-blur-[1px]">
          <div className="w-full max-w-md rounded-xl border border-[var(--sw-border)] bg-[var(--sw-surface)] shadow-xl overflow-hidden">
            <div className="p-5 space-y-3">
              <h3 className="text-base font-semibold text-[var(--sw-ink)]">Add Custom Application</h3>
              {addError && <InlineBanner tone="error" message={addError} />}
              <div>
                <label className="block text-xs font-medium text-[var(--sw-ink)] mb-1">App Name</label>
                <input
                  type="text"
                  value={appName}
                  onChange={(e) => setAppName(e.target.value)}
                  placeholder="My Browser"
                  className="w-full px-3 py-1.5 rounded-lg text-sm border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-[var(--sw-ink)] mb-1">Executable Path</label>
                <input
                  type="text"
                  value={appPath}
                  onChange={(e) => setAppPath(e.target.value)}
                  placeholder="C:\Program Files\App\app.exe"
                  className="w-full px-3 py-1.5 rounded-lg text-sm font-mono border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-[var(--sw-ink)] mb-1">Category</label>
                <select
                  value={appCategory}
                  onChange={(e) => setAppCategory(e.target.value as AppInfoEntry['category'])}
                  className="w-full px-3 py-1.5 rounded-lg text-sm border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
                >
                  <option value="Browser">Browser</option>
                  <option value="Messaging">Messaging</option>
                  <option value="Dev Tool">Dev Tool</option>
                  <option value="Media">Media</option>
                  <option value="Game">Game</option>
                </select>
              </div>
            </div>
            <div className="flex items-center justify-end gap-2 px-5 py-3 border-t border-[var(--sw-border-subtle)] bg-[var(--sw-surface-muted)]">
              <button
                type="button"
                onClick={() => setAddModalOpen(false)}
                className="px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] bg-[var(--sw-surface)] text-[var(--sw-ink)] cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => void handleAddApp()}
                className="px-3 py-1.5 rounded-lg text-xs font-medium bg-[var(--sw-accent)] text-white cursor-pointer"
              >
                Add App
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

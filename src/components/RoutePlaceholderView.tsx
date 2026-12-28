import { ArrowRight } from 'lucide-react';
import { getRouteMeta, ROUTE_REGISTRY, RouteName } from '../contracts';
import { useAppStore } from '../store/useAppStore';

export function RoutePlaceholderView({ route }: { route: RouteName }) {
  const { navigate, bridgeMode } = useAppStore();
  const meta = getRouteMeta(route);

  const siblingRoutes = ROUTE_REGISTRY.filter(
    (r) => r.section === meta.section && r.route !== meta.route
  );

  return (
    <div className="space-y-6">
      {/* Phase 1 Route Contract Card */}
      <section className="rounded-xl p-6 sm:p-8 sw-panel">
        <div className="flex flex-wrap items-baseline gap-2 text-xs sw-muted">
          <span className="capitalize">{meta.section.replace('-', ' & ')}</span>
          <span aria-hidden="true">·</span>
          <span className="font-mono">RouteName.{meta.enumName} ({meta.route})</span>
          <span aria-hidden="true">·</span>
          <span className="font-mono">{bridgeMode === 'mock' ? 'MockSieveWireBridge' : 'Tauri IPC'}</span>
        </div>

        <h2 className="mt-3 text-xl font-semibold tracking-tight">{meta.title}</h2>
        <p className="mt-2 max-w-2xl text-sm leading-relaxed sw-muted">{meta.description}</p>

        <dl
          className="mt-6 grid grid-cols-1 gap-4 pt-5 text-xs sm:grid-cols-3"
          style={{ borderTop: '1px solid var(--sw-border-subtle)' }}
        >
          <div>
            <dt className="sw-muted">Route Enum ID</dt>
            <dd className="mt-1 font-mono font-medium tabular-nums">{meta.route}</dd>
          </div>
          <div>
            <dt className="sw-muted">Connected Service Contract</dt>
            <dd className="mt-1 font-mono font-medium text-blue-600 dark:text-blue-400">
              {meta.serviceContract}
            </dd>
          </div>
          <div>
            <dt className="sw-muted">Implementation Phase</dt>
            <dd className="mt-1 font-medium">Shell Ready (Phase 1)</dd>
          </div>
        </dl>
      </section>

      {/* Related Routes in Same Section */}
      {siblingRoutes.length > 0 && (
        <section className="rounded-xl sw-panel overflow-hidden">
          <div className="px-6 py-3.5" style={{ borderBottom: '1px solid var(--sw-border)' }}>
            <h3 className="text-xs font-semibold sw-muted">
              Related routes in {meta.section.replace('-', ' & ')} ({siblingRoutes.length})
            </h3>
          </div>
          <div className="grid grid-cols-1 divide-y sm:grid-cols-2 sm:divide-y-0" style={{ borderColor: 'var(--sw-border-subtle)' }}>
            {siblingRoutes.map((item) => (
              <button
                key={item.route}
                type="button"
                onClick={() => navigate(item.route)}
                className="group flex items-center justify-between gap-3 px-6 py-3.5 text-start transition-colors hover:bg-slate-50 dark:hover:bg-slate-800/40"
                style={{ borderBottom: '1px solid var(--sw-border-subtle)' }}
              >
                <div className="min-w-0">
                  <p className="truncate text-sm font-medium group-hover:text-blue-600 dark:group-hover:text-blue-400">
                    {item.title}
                  </p>
                  <p className="truncate font-mono text-[11px] sw-muted">
                    #{item.route} · {item.enumName}
                  </p>
                </div>
                <ArrowRight className="h-3.5 w-3.5 shrink-0 sw-muted" />
              </button>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}

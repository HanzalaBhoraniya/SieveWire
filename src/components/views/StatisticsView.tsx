import { useEffect, useState } from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { ArrowLeft, ArrowRight, Trash2 } from 'lucide-react';
import {
  DetailedStatistics,
  Period,
  RouteName,
  StatisticsBreakdownItem,
  sieveWireBridge,
} from '../../contracts';
import { useAppStore } from '../../store/useAppStore';
import { formatBytesCompact } from '../../utils/validators';
import { ConfirmDialog, InlineBanner, PageHeader, SectionCard } from '../shared/Controls';

const PERIODS: { value: Period; label: string }[] = [
  { value: Period.Day, label: '1d' },
  { value: Period.Week, label: '7d' },
  { value: Period.TwoWeeks, label: '14d' },
  { value: Period.All, label: 'All' },
];

const NAV_TABS: { route: RouteName; label: string }[] = [
  { route: RouteName.Statistics, label: 'Overview' },
  { route: RouteName.StatisticsApps, label: 'Apps' },
  { route: RouteName.StatisticsExecutables, label: 'Executables' },
  { route: RouteName.StatisticsCompanies, label: 'Companies' },
  { route: RouteName.StatisticsDomains, label: 'Domains' },
  { route: RouteName.StatisticsSubdomains, label: 'Subdomains' },
  { route: RouteName.StatisticsDnsRequests, label: 'DNS Requests' },
];

export function StatisticsView({ route }: { route: RouteName }) {
  const navigate = useAppStore((s) => s.navigate);
  const [period, setPeriod] = useState<Period>(Period.Day);
  const [data, setData] = useState<DetailedStatistics | null>(null);
  const [selectedItem, setSelectedItem] = useState<StatisticsBreakdownItem | null>(null);
  const [clearOpen, setClearOpen] = useState(false);
  const [banner, setBanner] = useState<string | null>(null);

  useEffect(() => {
    void sieveWireBridge.statistics.getDetailedStatistics(period).then(setData);
  }, [period]);

  if (!data) return null;

  const totalBlocked =
    data.summary.blockedAds + data.summary.blockedTrackers + data.summary.blockedDns;

  const drillToDetail = (item: StatisticsBreakdownItem, targetRoute: RouteName) => {
    setSelectedItem(item);
    navigate(targetRoute);
  };

  const isDetailRoute =
    route === RouteName.StatisticsApp ||
    route === RouteName.StatisticsExecutable ||
    route === RouteName.StatisticsCompany ||
    route === RouteName.StatisticsDomain ||
    route === RouteName.StatisticsSubdomain;

  const listRouteMap: Record<RouteName, { title: string; items: StatisticsBreakdownItem[]; detailRoute: RouteName }> = {
    [RouteName.StatisticsApps]: { title: 'Statistics by Application', items: data.apps, detailRoute: RouteName.StatisticsApp },
    [RouteName.StatisticsExecutables]: { title: 'Statistics by Executable', items: data.executables, detailRoute: RouteName.StatisticsExecutable },
    [RouteName.StatisticsCompanies]: { title: 'Statistics by Company', items: data.companies, detailRoute: RouteName.StatisticsCompany },
    [RouteName.StatisticsDomains]: { title: 'Statistics by Domain', items: data.domains, detailRoute: RouteName.StatisticsDomain },
    [RouteName.StatisticsSubdomains]: { title: 'Statistics by Subdomain', items: data.subdomains, detailRoute: RouteName.StatisticsSubdomain },
    [RouteName.StatisticsDnsRequests]: { title: 'DNS Request Statistics', items: data.dnsRequests, detailRoute: RouteName.StatisticsDomain },
  } as Record<RouteName, { title: string; items: StatisticsBreakdownItem[]; detailRoute: RouteName }>;

  const activeList = listRouteMap[route];

  return (
    <div className="space-y-5">
      <PageHeader
        title={isDetailRoute && selectedItem ? selectedItem.name : activeList?.title ?? 'Statistics'}
        subtitle={
          isDetailRoute && selectedItem
            ? selectedItem.subtitle
            : 'Aggregated local traffic metrics stored offline (zero telemetry).'
        }
        actions={
          <>
            <div className="inline-flex rounded-lg border border-[var(--sw-border)] bg-[var(--sw-surface)] p-0.5">
              {PERIODS.map((p) => (
                <button
                  key={p.value}
                  type="button"
                  onClick={() => setPeriod(p.value)}
                  className={`px-2.5 py-1 rounded-md text-xs font-medium cursor-pointer transition-colors ${
                    period === p.value ? 'bg-[var(--sw-accent)] text-white' : 'text-[var(--sw-ink-muted)]'
                  }`}
                >
                  {p.label}
                </button>
              ))}
            </div>
            <button
              type="button"
              onClick={() => setClearOpen(true)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium text-red-600 dark:text-red-400 border border-red-500/30 hover:bg-red-500/10 cursor-pointer"
            >
              <Trash2 className="w-3.5 h-3.5" />
              Clear Stats
            </button>
          </>
        }
      />

      {banner && <InlineBanner tone="success" message={banner} onDismiss={() => setBanner(null)} />}

      {/* Sub-navigation tabs */}
      <div className="flex flex-wrap gap-1.5 border-b border-[var(--sw-border-subtle)] pb-3">
        {NAV_TABS.map((t) => {
          const active = route === t.route;
          return (
            <button
              key={t.route}
              type="button"
              onClick={() => navigate(t.route)}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-colors cursor-pointer ${
                active
                  ? 'bg-[var(--sw-accent)] text-white'
                  : 'border border-[var(--sw-border)] bg-[var(--sw-surface)] text-[var(--sw-ink-muted)] hover:text-[var(--sw-ink)]'
              }`}
            >
              {t.label}
            </button>
          );
        })}
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-2 lg:grid-cols-6 gap-3">
        {[
          { label: 'Total Requests', value: data.summary.totalRequests.toLocaleString() },
          { label: 'Blocked Ads', value: data.summary.blockedAds.toLocaleString() },
          { label: 'Blocked Trackers', value: data.summary.blockedTrackers.toLocaleString() },
          { label: 'DNS Blocked', value: data.summary.blockedDns.toLocaleString() },
          { label: 'Data Saved', value: formatBytesCompact(data.summary.savedBytes) },
          { label: 'Block Ratio', value: `${data.blockRatioPct}%` },
        ].map((kpi) => (
          <div key={kpi.label} className="rounded-xl border border-[var(--sw-border)] bg-[var(--sw-surface)] p-3.5">
            <div className="text-[11px] text-[var(--sw-ink-muted)]">{kpi.label}</div>
            <div className="text-lg font-semibold font-mono tabular-nums text-[var(--sw-ink)] mt-1">
              {kpi.value}
            </div>
          </div>
        ))}
      </div>

      {/* Detail Route View */}
      {isDetailRoute && selectedItem ? (
        <div className="space-y-4">
          <button
            type="button"
            onClick={() =>
              navigate(
                route === RouteName.StatisticsApp
                  ? RouteName.StatisticsApps
                  : route === RouteName.StatisticsExecutable
                  ? RouteName.StatisticsExecutables
                  : route === RouteName.StatisticsCompany
                  ? RouteName.StatisticsCompanies
                  : route === RouteName.StatisticsDomain
                  ? RouteName.StatisticsDomains
                  : RouteName.StatisticsSubdomains
              )
            }
            className="inline-flex items-center gap-1.5 text-xs font-medium text-[var(--sw-accent)] hover:underline cursor-pointer"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            Back to category list
          </button>

          <SectionCard title="Breakdown Summary">
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 text-xs">
              <div>
                <div className="text-[var(--sw-ink-muted)]">Total Requests</div>
                <div className="font-mono text-base font-semibold tabular-nums text-[var(--sw-ink)] mt-0.5">
                  {selectedItem.totalRequests.toLocaleString()}
                </div>
              </div>
              <div>
                <div className="text-[var(--sw-ink-muted)]">Blocked</div>
                <div className="font-mono text-base font-semibold tabular-nums text-red-600 dark:text-red-400 mt-0.5">
                  {selectedItem.blockedRequests.toLocaleString()}
                </div>
              </div>
              <div>
                <div className="text-[var(--sw-ink-muted)]">Estimated Data Saved</div>
                <div className="font-mono text-base font-semibold tabular-nums text-[var(--sw-ink)] mt-0.5">
                  {formatBytesCompact(selectedItem.savedBytes)}
                </div>
              </div>
            </div>

            {selectedItem.relatedItems && selectedItem.relatedItems.length > 0 && (
              <div className="mt-4 pt-3 border-t border-[var(--sw-border-subtle)] space-y-2">
                <div className="text-xs font-semibold text-[var(--sw-ink)]">Related Endpoints</div>
                <ul className="divide-y divide-[var(--sw-border-subtle)]">
                  {selectedItem.relatedItems.map((rel) => (
                    <li key={rel.label} className="flex items-center justify-between py-2 text-xs font-mono">
                      <span className="text-[var(--sw-ink)] truncate">{rel.label}</span>
                      <span className="text-[var(--sw-ink-muted)] tabular-nums shrink-0">
                        {rel.blocked.toLocaleString()} blocked / {rel.count.toLocaleString()}
                      </span>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </SectionCard>
        </div>
      ) : activeList ? (
        <SectionCard title={activeList.title} description="Click any row to inspect detailed metrics.">
          <div className="divide-y divide-[var(--sw-border-subtle)]">
            {activeList.items.map((item) => {
              const pct = item.totalRequests > 0 ? Math.round((item.blockedRequests / item.totalRequests) * 100) : 0;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => drillToDetail(item, activeList.detailRoute)}
                  className="w-full flex items-center justify-between gap-4 py-3 text-start hover:bg-[var(--sw-canvas)]/60 px-2 rounded-lg transition-colors cursor-pointer"
                >
                  <div className="min-w-0 flex-1">
                    <div className="text-sm font-medium text-[var(--sw-ink)] truncate">{item.name}</div>
                    <div className="text-xs text-[var(--sw-ink-muted)] truncate mt-0.5">{item.subtitle}</div>
                    <div className="mt-1.5 h-1.5 max-w-xs rounded-full bg-[var(--sw-surface-muted)] overflow-hidden">
                      <div className="h-full bg-[var(--sw-accent)]" style={{ width: `${pct}%` }} />
                    </div>
                  </div>
                  <div className="flex items-center gap-4 shrink-0 text-xs font-mono tabular-nums">
                    <div className="text-end">
                      <div className="text-[var(--sw-ink)] font-semibold">
                        {item.blockedRequests.toLocaleString()} blocked
                      </div>
                      <div className="text-[var(--sw-ink-muted)]">{item.totalRequests.toLocaleString()} total</div>
                    </div>
                    <ArrowRight className="w-4 h-4 text-[var(--sw-ink-muted)]" />
                  </div>
                </button>
              );
            })}
          </div>
        </SectionCard>
      ) : (
        <>
          {/* Time-Series Chart */}
          <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
            <SectionCard
              title="Blocked vs Allowed Requests"
              description={`${totalBlocked.toLocaleString()} total blocked in selected window`}
              className="xl:col-span-2"
            >
              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={data.timeSeries}>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.2)" />
                    <XAxis dataKey="label" tick={{ fontSize: 11 }} stroke="currentColor" opacity={0.6} />
                    <YAxis tick={{ fontSize: 11 }} stroke="currentColor" opacity={0.6} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: 'var(--sw-surface)',
                        borderColor: 'var(--sw-border)',
                        borderRadius: '8px',
                        fontSize: '12px',
                      }}
                    />
                    <Area
                      type="monotone"
                      dataKey="allowed"
                      stackId="1"
                      stroke="#64748b"
                      fill="#64748b"
                      fillOpacity={0.18}
                      name="Allowed"
                    />
                    <Area
                      type="monotone"
                      dataKey="blocked"
                      stackId="1"
                      stroke="#2563eb"
                      fill="#2563eb"
                      fillOpacity={0.35}
                      name="Blocked"
                    />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </SectionCard>

            <SectionCard title="Top Companies" description="Blocked tracker & ad organizations">
              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={[...data.companies].sort((a, b) => b.blockedRequests - a.blockedRequests)}
                    layout="vertical"
                  >
                    <XAxis type="number" tick={{ fontSize: 10 }} stroke="currentColor" opacity={0.6} />
                    <YAxis
                      type="category"
                      dataKey="name"
                      width={110}
                      tick={{ fontSize: 10 }}
                      stroke="currentColor"
                      opacity={0.7}
                    />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: 'var(--sw-surface)',
                        borderColor: 'var(--sw-border)',
                        borderRadius: '8px',
                        fontSize: '12px',
                      }}
                    />
                    <Bar dataKey="blockedRequests" fill="#2563eb" radius={[0, 4, 4, 0]} name="Blocked" />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </SectionCard>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <SectionCard
              title="Top Applications"
              actions={
                <button
                  type="button"
                  onClick={() => navigate(RouteName.StatisticsApps)}
                  className="text-xs font-medium text-[var(--sw-accent)] hover:underline cursor-pointer"
                >
                  View all
                </button>
              }
            >
              <ul className="divide-y divide-[var(--sw-border-subtle)] text-xs">
                {data.apps.slice(0, 4).map((a) => (
                  <li key={a.id} className="flex items-center justify-between py-2">
                    <button
                      type="button"
                      onClick={() => drillToDetail(a, RouteName.StatisticsApp)}
                      className="text-[var(--sw-ink)] font-medium hover:text-[var(--sw-accent)] cursor-pointer truncate"
                    >
                      {a.name}
                    </button>
                    <span className="font-mono tabular-nums text-[var(--sw-ink-muted)]">
                      {a.blockedRequests.toLocaleString()} blocked
                    </span>
                  </li>
                ))}
              </ul>
            </SectionCard>

            <SectionCard
              title="Top DNS Queries"
              actions={
                <button
                  type="button"
                  onClick={() => navigate(RouteName.StatisticsDnsRequests)}
                  className="text-xs font-medium text-[var(--sw-accent)] hover:underline cursor-pointer"
                >
                  View all
                </button>
              }
            >
              <ul className="divide-y divide-[var(--sw-border-subtle)] text-xs">
                {data.dnsRequests.slice(0, 4).map((d) => (
                  <li key={d.id} className="flex items-center justify-between py-2">
                    <span className="font-mono text-[var(--sw-ink)] truncate">{d.name}</span>
                    <span className="font-mono tabular-nums text-[var(--sw-ink-muted)] shrink-0">
                      {d.blockedRequests.toLocaleString()} blocked
                    </span>
                  </li>
                ))}
              </ul>
            </SectionCard>
          </div>
        </>
      )}

      <ConfirmDialog
        open={clearOpen}
        title="Clear all local statistics?"
        description="Resets aggregated request, ad, tracker, DNS, and bandwidth counters to zero."
        confirmLabel="Clear Statistics"
        destructive
        onCancel={() => setClearOpen(false)}
        onConfirm={() => {
          setClearOpen(false);
          void sieveWireBridge.statistics
            .clearStatistics()
            .then(() => sieveWireBridge.statistics.getDetailedStatistics(period))
            .then((next) => {
              setData(next);
              setBanner('Local statistics cleared.');
            });
        }}
      />
    </div>
  );
}

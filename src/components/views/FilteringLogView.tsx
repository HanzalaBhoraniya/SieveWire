import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Ban,
  Download,
  Pause,
  Play,
  Search,
  Trash2,
  Zap,
} from 'lucide-react';
import {
  ContentTypeUI,
  FilteringLogActionCode,
  FilteringLogRecord,
  LogRecordType,
  sieveWireBridge,
} from '../../contracts';
import {
  AUTOCOMPLETE_RECORDS_COUNT,
  LOG_BLOCK_TYPE_LABELS,
  LOG_RECORD_TYPE_LABELS,
  MAX_RECORDS_COUNT,
} from '../../utils/logSimulator';
import { InlineBanner, PageHeader } from '../shared/Controls';
import { AddRuleDialog } from './AddRuleDialog';
import { LogInspectorDrawer } from './LogInspectorDrawer';

const ROW_HEIGHT = 40;
const OVERSCAN = 10;

const CONTENT_PILLS: { mask: ContentTypeUI; label: string }[] = [
  { mask: ContentTypeUI.HTML, label: 'HTML' },
  { mask: ContentTypeUI.CSS, label: 'CSS' },
  { mask: ContentTypeUI.Javascript, label: 'JS' },
  { mask: ContentTypeUI.Ajax, label: 'Ajax' },
  { mask: ContentTypeUI.Image, label: 'Image' },
  { mask: ContentTypeUI.Media, label: 'Media' },
  { mask: ContentTypeUI.Connection, label: 'Conn' },
  { mask: ContentTypeUI.HttpsTunnel, label: 'HTTPS' },
  { mask: ContentTypeUI.Cookie, label: 'Cookie' },
  { mask: ContentTypeUI.DNS, label: 'DNS' },
  { mask: 513 as ContentTypeUI, label: 'Other' },
];

const STATUS_BADGE_STYLE: Record<LogRecordType, string> = {
  [LogRecordType.Blocked]: 'text-red-700 dark:text-red-300 bg-red-500/10 border-red-500/25',
  [LogRecordType.Whitelisted]: 'text-emerald-700 dark:text-emerald-300 bg-emerald-500/10 border-emerald-500/25',
  [LogRecordType.Processed]: 'text-amber-700 dark:text-amber-300 bg-amber-500/10 border-amber-500/25',
  [LogRecordType.ProcessedMeta]: 'text-blue-700 dark:text-blue-300 bg-blue-500/10 border-blue-500/25',
  [LogRecordType.Failed]: 'text-rose-700 dark:text-rose-300 bg-rose-500/10 border-rose-500/25',
  [LogRecordType.Bypassed]: 'text-[var(--sw-ink-muted)] bg-[var(--sw-surface-muted)] border-[var(--sw-border)]',
};

export function FilteringLogView() {
  const [records, setRecords] = useState<FilteringLogRecord[]>([]);
  const [paused, setPaused] = useState(false);
  const [debugFlags, setDebugFlags] = useState(0);
  const [banner, setBanner] = useState<{ tone: 'success' | 'info' | 'warning'; msg: string } | null>(null);

  // Search with 500ms debounce + autocomplete
  const [searchInput, setSearchInput] = useState('');
  const [debouncedSearch, setDebouncedSearch] = useState('');
  const [showAutocomplete, setShowAutocomplete] = useState(false);

  // Filters
  const [partyFilter, setPartyFilter] = useState<'all' | '1p' | '3p'>('all');
  const [statusFilter, setStatusFilter] = useState<Set<LogRecordType | 'user'>>(new Set());
  const [contentMask, setContentMask] = useState<number>(0); // 0 = Any

  // Selection & modals
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [ruleDialogTarget, setRuleDialogTarget] = useState<{
    record: FilteringLogRecord;
    action: FilteringLogActionCode;
  } | null>(null);

  // Virtualizer scroll state
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const [viewportHeight, setViewportHeight] = useState(460);
  const postApplyTimerRef = useRef<number | null>(null);

  const pausedRef = useRef(paused);
  useEffect(() => {
    pausedRef.current = paused;
  }, [paused]);

  // Opt-in AGDeveloperModeFlags = 14 lifecycle on mount / unmount
  useEffect(() => {
    void sieveWireBridge.filteringLog.setActive(true).then(() =>
      sieveWireBridge.filteringLog.getDebugFlags().then(setDebugFlags)
    );
    void sieveWireBridge.filteringLog.getRecentRecords(MAX_RECORDS_COUNT).then(setRecords);

    const unsub = sieveWireBridge.events.subscribe((ev) => {
      if (ev.type === 'FilteringLogDebugChanged') {
        setDebugFlags(ev.developerModeFlags);
      } else if (ev.type === 'NewFilteringLogRecord') {
        if (pausedRef.current) return;
        setRecords((prev) => [ev.record, ...prev].slice(0, MAX_RECORDS_COUNT));
      }
    });

    return () => {
      unsub();
      void sieveWireBridge.filteringLog.setActive(false);
      if (postApplyTimerRef.current !== null) {
        window.clearTimeout(postApplyTimerRef.current);
      }
    };
  }, []);

  // 500ms search debounce
  useEffect(() => {
    const t = window.setTimeout(() => setDebouncedSearch(searchInput.trim().toLowerCase()), 500);
    return () => window.clearTimeout(t);
  }, [searchInput]);

  // Track virtual container height
  useEffect(() => {
    const el = scrollRef.current;
    if (!el) return;
    const ro = new ResizeObserver((entries) => {
      for (const entry of entries) setViewportHeight(entry.contentRect.height);
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  // Autocomplete index over latest 1,000 records
  const autocompleteSuggestions = useMemo(() => {
    const q = searchInput.trim().toLowerCase();
    if (!q) return [];
    const seen = new Set<string>();
    const sample = records.slice(0, AUTOCOMPLETE_RECORDS_COUNT);
    for (const r of sample) {
      if (r.host.toLowerCase().includes(q)) seen.add(r.host);
      if (r.appExecutable.toLowerCase().includes(q)) seen.add(r.appExecutable);
      if (r.rule && r.rule.toLowerCase().includes(q)) seen.add(r.rule);
      if (seen.size >= 8) break;
    }
    return Array.from(seen);
  }, [records, searchInput]);

  const filteredRecords = useMemo(() => {
    return records.filter((r) => {
      if (partyFilter === '1p' && r.isThirdParty) return false;
      if (partyFilter === '3p' && !r.isThirdParty) return false;
      if (statusFilter.size > 0) {
        const effType =
          r.usePostAppliedLogRecordType && r.postAppliedLogRecordType !== null && r.postAppliedLogRecordType !== undefined
            ? r.postAppliedLogRecordType
            : r.logRecordType;
        const matchUser = statusFilter.has('user') && r.isUserRule;
        if (!statusFilter.has(effType) && !matchUser) return false;
      }
      if (contentMask !== 0) {
        if ((contentMask & r.contentType) === 0) return false;
      }
      if (debouncedSearch) {
        const hay = `${r.url} ${r.host} ${r.appExecutable} ${r.rule ?? ''} ${r.source ?? ''}`.toLowerCase();
        if (!hay.includes(debouncedSearch)) return false;
      }
      return true;
    });
  }, [records, partyFilter, statusFilter, contentMask, debouncedSearch]);

  const selectedRecord = useMemo(
    () => records.find((r) => r.requestArgId === selectedId) ?? null,
    [records, selectedId]
  );

  // Virtualized slice
  const totalHeight = filteredRecords.length * ROW_HEIGHT;
  const startIndex = Math.max(0, Math.floor(scrollTop / ROW_HEIGHT) - OVERSCAN);
  const endIndex = Math.min(
    filteredRecords.length,
    Math.ceil((scrollTop + viewportHeight) / ROW_HEIGHT) + OVERSCAN
  );
  const visibleRows = filteredRecords.slice(startIndex, endIndex);

  const toggleStatus = (key: LogRecordType | 'user') => {
    setStatusFilter((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  const toggleContentBit = (mask: number) => {
    setContentMask((prev) => (prev & mask ? prev & ~mask : prev | mask));
  };

  const handleBurst = async (count: number) => {
    const next = await sieveWireBridge.filteringLog.simulateBurst(count);
    setRecords(next);
    setBanner({
      tone: 'info',
      msg: `Added +${count.toLocaleString()} simulated events.`,
    });
  };

  const handleExport = (format: 'json' | 'har') => {
    const payload =
      format === 'json'
        ? JSON.stringify(filteredRecords.slice(0, 2000), null, 2)
        : JSON.stringify(
            {
              log: {
                version: '1.2',
                creator: { name: 'SieveWire', version: '0.3.0' },
                entries: filteredRecords.slice(0, 500).map((r) => ({
                  startedDateTime: new Date(r.time).toISOString(),
                  time: r.elapsedMs,
                  request: {
                    method: r.method,
                    url: r.url,
                    httpVersion: r.protocolType,
                    headers: Object.entries(r.requestHeaders).map(([name, value]) => ({ name, value })),
                    bodySize: r.requestSizeBytes,
                  },
                  response: {
                    status: r.statusCode,
                    statusText: r.statusDescription ?? '',
                    httpVersion: r.protocolType,
                    headers: Object.entries(r.responseHeaders).map(([name, value]) => ({ name, value })),
                    bodySize: r.responseSizeBytes,
                  },
                })),
              },
            },
            null,
            2
          );
    const blob = new Blob([payload], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = format === 'json' ? 'sievewire-filtering-log.json' : 'sievewire-filtering-log.har';
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleRuleSaved = (ruleText: string, action: FilteringLogActionCode) => {
    setBanner({
      tone: 'success',
      msg: `Saved rule "${ruleText}". Running 1s throttled post-apply re-evaluation…`,
    });
    if (postApplyTimerRef.current !== null) window.clearTimeout(postApplyTimerRef.current);
    postApplyTimerRef.current = window.setTimeout(() => {
      void sieveWireBridge.filteringLog.processPostApplyRules(ruleText, action).then((updated) => {
        setRecords(updated);
        setBanner({ tone: 'success', msg: `Post-apply complete for "${ruleText}".` });
      });
    }, 1000);
  };

  return (
    <div className="space-y-4">
      <PageHeader
        title="Filtering Log"
        subtitle={`Ring buffer: ${records.length.toLocaleString()} / ${MAX_RECORDS_COUNT.toLocaleString()} · ${
          debugFlags > 0 ? 'Developer debug capture active' : 'Zero-overhead idle mode'
        }`}
        actions={
          <>
            <button
              type="button"
              onClick={() => setPaused((p) => !p)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] bg-[var(--sw-surface)] text-[var(--sw-ink)] cursor-pointer"
            >
              {paused ? <Play className="w-3.5 h-3.5" /> : <Pause className="w-3.5 h-3.5" />}
              {paused ? 'Resume' : 'Pause'}
            </button>
            <button
              type="button"
              onClick={() => void handleBurst(50)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] bg-[var(--sw-surface)] text-[var(--sw-ink)] cursor-pointer"
            >
              <Zap className="w-3.5 h-3.5" />
              +50 Events
            </button>
            <button
              type="button"
              onClick={() => void handleBurst(2000)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] bg-[var(--sw-surface)] text-[var(--sw-ink)] cursor-pointer"
            >
              +2,000 Burst
            </button>
            <button
              type="button"
              onClick={() => handleExport('har')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] bg-[var(--sw-surface)] text-[var(--sw-ink)] cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              HAR 1.2
            </button>
            <button
              type="button"
              onClick={() => handleExport('json')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] bg-[var(--sw-surface)] text-[var(--sw-ink)] cursor-pointer"
            >
              JSON
            </button>
            <button
              type="button"
              onClick={() =>
                void sieveWireBridge.filteringLog.clearRecords().then(() => {
                  setRecords([]);
                  setSelectedId(null);
                })
              }
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium text-red-600 dark:text-red-400 border border-red-500/30 hover:bg-red-500/10 cursor-pointer"
            >
              <Trash2 className="w-3.5 h-3.5" />
              Clear
            </button>
          </>
        }
      />

      {banner && <InlineBanner tone={banner.tone} message={banner.msg} onDismiss={() => setBanner(null)} />}

      {/* Search & Filters */}
      <div className="rounded-xl border border-[var(--sw-border)] bg-[var(--sw-surface)] p-3.5 space-y-3">
        <div className="flex flex-col lg:flex-row gap-3">
          {/* Debounced Search + Autocomplete */}
          <div className="relative flex-1">
            <Search className="w-3.5 h-3.5 absolute start-3 top-1/2 -translate-y-1/2 text-[var(--sw-ink-muted)]" />
            <input
              type="text"
              value={searchInput}
              onFocus={() => setShowAutocomplete(true)}
              onBlur={() => window.setTimeout(() => setShowAutocomplete(false), 150)}
              onChange={(e) => setSearchInput(e.target.value)}
              placeholder="Search host, URL, app, rule… (500 ms debounced, 1,000-record autocomplete)"
              className="w-full ps-9 pe-3 py-1.5 rounded-lg text-xs border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
            />
            {showAutocomplete && autocompleteSuggestions.length > 0 && (
              <ul className="absolute z-20 mt-1 w-full rounded-lg border border-[var(--sw-border)] bg-[var(--sw-surface)] shadow-lg overflow-hidden">
                {autocompleteSuggestions.map((item) => (
                  <li key={item}>
                    <button
                      type="button"
                      onMouseDown={() => {
                        setSearchInput(item);
                        setDebouncedSearch(item.toLowerCase());
                        setShowAutocomplete(false);
                      }}
                      className="w-full text-start px-3 py-1.5 text-xs font-mono text-[var(--sw-ink)] hover:bg-[var(--sw-surface-muted)] cursor-pointer truncate"
                    >
                      {item}
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </div>

          {/* Party Toggles */}
          <div className="inline-flex rounded-lg border border-[var(--sw-border)] bg-[var(--sw-canvas)] p-0.5 shrink-0">
            {[
              { id: 'all' as const, label: 'All Parties' },
              { id: '1p' as const, label: 'First-Party' },
              { id: '3p' as const, label: 'Third-Party' },
            ].map((p) => (
              <button
                key={p.id}
                type="button"
                onClick={() => setPartyFilter(p.id)}
                className={`px-2.5 py-1 rounded-md text-xs font-medium cursor-pointer transition-colors ${
                  partyFilter === p.id
                    ? 'bg-[var(--sw-accent)] text-white'
                    : 'text-[var(--sw-ink-muted)] hover:text-[var(--sw-ink)]'
                }`}
              >
                {p.label}
              </button>
            ))}
          </div>
        </div>

        {/* Status Toggles */}
        <div className="flex flex-wrap items-center gap-1.5">
          {[
            { id: LogRecordType.Blocked, label: 'Blocked' },
            { id: LogRecordType.Whitelisted, label: 'Whitelisted' },
            { id: LogRecordType.Processed, label: 'Processed' },
            { id: LogRecordType.ProcessedMeta, label: 'ProcessedMeta' },
            { id: LogRecordType.Failed, label: 'Failed' },
            { id: LogRecordType.Bypassed, label: 'Bypassed' },
            { id: 'user' as const, label: 'User Rules' },
          ].map((st) => {
            const active = statusFilter.has(st.id);
            return (
              <button
                key={String(st.id)}
                type="button"
                onClick={() => toggleStatus(st.id)}
                className={`px-2 py-1 rounded-md text-[11px] font-medium border cursor-pointer transition-colors ${
                  active
                    ? 'border-[var(--sw-accent)] bg-[var(--sw-accent)]/12 text-[var(--sw-ink)]'
                    : 'border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink-muted)]'
                }`}
              >
                {st.label}
              </button>
            );
          })}
          <span className="ms-auto text-[11px] text-[var(--sw-ink-muted)] tabular-nums">
            Showing {filteredRecords.length.toLocaleString()} matches
          </span>
        </div>

        {/* ContentTypeUI Bitmask Pills */}
        <div className="flex flex-wrap items-center gap-1">
          {CONTENT_PILLS.map((pill) => {
            const active = (contentMask & pill.mask) !== 0;
            return (
              <button
                key={pill.label}
                type="button"
                onClick={() => toggleContentBit(pill.mask)}
                className={`px-2 py-0.5 rounded text-[11px] font-mono border cursor-pointer transition-colors ${
                  active
                    ? 'border-[var(--sw-accent)] bg-[var(--sw-accent)] text-white'
                    : 'border-[var(--sw-border-subtle)] bg-[var(--sw-canvas)] text-[var(--sw-ink-muted)] hover:text-[var(--sw-ink)]'
                }`}
              >
                {pill.label}
              </button>
            );
          })}
          {contentMask !== 0 && (
            <button
              type="button"
              onClick={() => setContentMask(0)}
              className="px-2 py-0.5 text-[11px] text-[var(--sw-accent)] hover:underline cursor-pointer"
            >
              Reset type
            </button>
          )}
        </div>
      </div>

      {/* Main Split View: Virtualized Table + Inspector */}
      <div className={`grid grid-cols-1 gap-4 ${selectedRecord ? 'xl:grid-cols-[1fr_420px]' : ''}`}>
        <div className="rounded-xl border border-[var(--sw-border)] bg-[var(--sw-surface)] overflow-hidden min-w-0">
          {/* Header Row */}
          <div className="overflow-x-auto">
            <div className={selectedRecord ? 'min-w-[600px]' : 'min-w-[820px]'}>
              <div
                className={`grid gap-2 px-3 py-2 border-b border-[var(--sw-border-subtle)] bg-[var(--sw-surface-muted)] text-[10px] font-semibold uppercase tracking-wide text-[var(--sw-ink-muted)] ${
                  selectedRecord
                    ? 'grid-cols-[76px_96px_54px_minmax(180px,1fr)_84px_56px_30px]'
                    : 'grid-cols-[88px_108px_100px_68px_minmax(180px,1fr)_92px_68px_58px_52px_34px]'
                }`}
              >
                <div>Time</div>
                <div>Status</div>
                {!selectedRecord && <div>BlockType</div>}
                <div>Method</div>
                <div>Host / Rule</div>
                <div>App</div>
                <div>Type</div>
                {!selectedRecord && <div className="text-end">Size</div>}
                {!selectedRecord && <div className="text-end">ms</div>}
                <div />
              </div>

              <div
                ref={scrollRef}
                onScroll={(e) => setScrollTop(e.currentTarget.scrollTop)}
                className="overflow-y-auto relative"
                style={{ height: '500px' }}
              >
                {filteredRecords.length === 0 ? (
                  <div className="py-16 text-center text-xs text-[var(--sw-ink-muted)]">
                    No records match the active filters.
                  </div>
                ) : (
                  <div style={{ height: `${totalHeight}px`, position: 'relative' }}>
                    {visibleRows.map((rec, i) => {
                      const rowIdx = startIndex + i;
                      const isSelected = rec.requestArgId === selectedId;
                      const effType =
                        rec.usePostAppliedLogRecordType &&
                        rec.postAppliedLogRecordType !== null &&
                        rec.postAppliedLogRecordType !== undefined
                          ? rec.postAppliedLogRecordType
                          : rec.logRecordType;
                      return (
                        <div
                          key={rec.requestArgId}
                          onClick={() => setSelectedId(rec.requestArgId)}
                          style={{
                            position: 'absolute',
                            top: `${rowIdx * ROW_HEIGHT}px`,
                            left: 0,
                            right: 0,
                            height: `${ROW_HEIGHT}px`,
                          }}
                          className={`grid gap-2 items-center px-3 border-b border-[var(--sw-border-subtle)] text-[11px] cursor-pointer transition-colors ${
                            selectedRecord
                              ? 'grid-cols-[76px_96px_54px_minmax(180px,1fr)_84px_56px_30px]'
                              : 'grid-cols-[88px_108px_100px_68px_minmax(180px,1fr)_92px_68px_58px_52px_34px]'
                          } ${
                            isSelected
                              ? 'bg-[var(--sw-accent)]/10'
                              : 'hover:bg-[var(--sw-canvas)]'
                          }`}
                        >
                          <div className="font-mono text-[var(--sw-ink-muted)] tabular-nums truncate">
                            {rec.startProcessRequestTimeString}
                          </div>
                          <div className="min-w-0">
                            <span
                              className={`inline-block px-1.5 py-0.5 rounded border text-[10px] font-medium truncate max-w-full ${
                                STATUS_BADGE_STYLE[effType]
                              }`}
                            >
                              {rec.usePostAppliedLogRecordType ? '↻ ' : ''}
                              {LOG_RECORD_TYPE_LABELS[effType]}
                            </span>
                          </div>
                          {!selectedRecord && (
                            <div className="font-mono text-[10px] text-[var(--sw-ink-muted)] truncate">
                              {LOG_BLOCK_TYPE_LABELS[rec.blockType]}
                            </div>
                          )}
                          <div className="font-mono text-[10px] text-[var(--sw-ink)] truncate">
                            {rec.isDnsBased ? rec.dnsType ?? 'A' : rec.method}
                          </div>
                          <div className="min-w-0">
                            <div className="font-mono text-[var(--sw-ink)] truncate">{rec.host}</div>
                            {rec.rule && (
                              <div className="font-mono text-[10px] text-[var(--sw-ink-muted)] truncate">
                                {rec.rule}
                              </div>
                            )}
                          </div>
                          <div className="font-mono text-[10px] text-[var(--sw-ink-muted)] truncate">
                            {rec.appExecutable}
                          </div>
                          <div className="text-[10px] text-[var(--sw-ink-muted)] truncate">
                            {rec.contentTypeString}
                          </div>
                          {!selectedRecord && (
                            <div className="font-mono text-[10px] text-[var(--sw-ink-muted)] tabular-nums text-end">
                              {rec.size}
                            </div>
                          )}
                          {!selectedRecord && (
                            <div className="font-mono text-[10px] text-[var(--sw-ink-muted)] tabular-nums text-end">
                              {rec.elapsedMs}
                            </div>
                          )}
                          <div className="text-end">
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                setRuleDialogTarget({
                                  record: rec,
                                  action:
                                    effType === LogRecordType.Blocked
                                      ? FilteringLogActionCode.Unblock
                                      : FilteringLogActionCode.Block,
                                });
                              }}
                              title="Create rule"
                              className="p-1 rounded text-[var(--sw-ink-muted)] hover:text-[var(--sw-accent)] cursor-pointer"
                            >
                              <Ban className="w-3.5 h-3.5" />
                            </button>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            </div>
          </div>
        </div>

        {selectedRecord && (
          <LogInspectorDrawer
            record={selectedRecord}
            onClose={() => setSelectedId(null)}
            onOpenRuleDialog={(rec, action) => setRuleDialogTarget({ record: rec, action })}
          />
        )}
      </div>

      <AddRuleDialog
        record={ruleDialogTarget?.record ?? null}
        initialAction={ruleDialogTarget?.action}
        onClose={() => setRuleDialogTarget(null)}
        onSaved={handleRuleSaved}
      />
    </div>
  );
}

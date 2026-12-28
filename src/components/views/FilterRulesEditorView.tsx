import { ReactNode, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Code2,
  Download,
  List,
  Plus,
  Redo2,
  Search,
  Trash2,
  Undo2,
  Upload,
  Zap,
} from 'lucide-react';
import { InactiveReason, RouteName, sieveWireBridge } from '../../contracts';
import { useAppStore } from '../../store/useAppStore';
import { InlineBanner, PageHeader, Switch } from '../shared/Controls';

const BATCH_SIZE = 2000;
const BATCH_DELAY_MS = 10;
const RULE_ROW_HEIGHT = 34;

function highlightAdblockLine(line: string): ReactNode {
  const t = line.trimStart();
  if (t.startsWith('!#')) {
    return <span className="text-fuchsia-600 dark:text-fuchsia-400 font-semibold">{line}</span>;
  }
  if (t.startsWith('!')) {
    return <span className="text-slate-400 dark:text-slate-500 italic">{line}</span>;
  }
  if (t.startsWith('@@')) {
    return <span className="text-emerald-600 dark:text-emerald-400">{line}</span>;
  }
  const scriptIdx = line.indexOf('#%#');
  if (scriptIdx >= 0) {
    return (
      <>
        <span className="text-[var(--sw-ink)]">{line.slice(0, scriptIdx)}</span>
        <span className="text-amber-600 dark:text-amber-400 font-semibold">#%#</span>
        <span className="text-sky-600 dark:text-sky-400">{line.slice(scriptIdx + 3)}</span>
      </>
    );
  }
  for (const marker of ['#$#', '#@#', '##']) {
    const idx = line.indexOf(marker);
    if (idx >= 0) {
      return (
        <>
          <span className="text-[var(--sw-ink)]">{line.slice(0, idx)}</span>
          <span className="text-violet-600 dark:text-violet-400 font-semibold">{marker}</span>
          <span className="text-teal-600 dark:text-teal-400">{line.slice(idx + marker.length)}</span>
        </>
      );
    }
  }
  const optIdx = line.indexOf('$');
  if (optIdx >= 0) {
    return (
      <>
        <span className="text-[var(--sw-ink)]">{line.slice(0, optIdx)}</span>
        <span className="text-blue-600 dark:text-blue-400">{line.slice(optIdx)}</span>
      </>
    );
  }
  return <span className="text-[var(--sw-ink)]">{line}</span>;
}

export function FilterRulesEditorView({ route }: { route: RouteName }) {
  const settings = useAppStore((s) => s.settings);
  const navigate = useAppStore((s) => s.navigate);

  const isDnsRoute =
    route === RouteName.ProtectionDnsUserRules ||
    route === RouteName.ProtectionDnsUserRulesAddOrEdit;

  const [sourceKey, setSourceKey] = useState<string>(isDnsRoute ? 'dns' : 'http');
  const [viewMode, setViewMode] = useState<'list' | 'code'>('list');

  // Rules & disabled rules (separate persistence matching SaveDisabledRules)
  const [allRules, setAllRules] = useState<string[]>([]);
  const [loadedRules, setLoadedRules] = useState<string[]>([]);
  const [disabledSet, setDisabledSet] = useState<Set<string>>(new Set());
  const [loadingProgress, setLoadingProgress] = useState<{ loaded: number; total: number } | null>(null);

  // Code editor with undo/redo
  const [editorText, setEditorText] = useState('');
  const [undoStack, setUndoStack] = useState<string[]>([]);
  const [redoStack, setRedoStack] = useState<string[]>([]);
  const [replaceFind, setReplaceFind] = useState('');
  const [replaceWith, setReplaceWith] = useState('');

  // List controls
  const [search, setSearch] = useState('');
  const [newRule, setNewRule] = useState('');
  const [banner, setBanner] = useState<{ tone: 'success' | 'error' | 'info' | 'warning'; msg: string } | null>(null);

  // Virtualized scroll for large lists
  const listScrollRef = useRef<HTMLDivElement | null>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const fileRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    setSourceKey(isDnsRoute ? 'dns' : 'http');
  }, [isDnsRoute]);

  const loadSourceBatched = async (key: string, overrideRules?: string[]) => {
    const [rules, disabled] = await Promise.all([
      overrideRules
        ? Promise.resolve(overrideRules)
        : key === 'http' || key === 'dns'
        ? sieveWireBridge.filterEditor.getUserRules(key)
        : sieveWireBridge.filterEditor.getFilterListRules(key),
      sieveWireBridge.filterEditor.getDisabledRules(key),
    ]);

    setAllRules(rules);
    setDisabledSet(new Set(disabled));
    setEditorText(rules.join('\n'));
    setUndoStack([]);
    setRedoStack([]);

    if (rules.length <= BATCH_SIZE) {
      setLoadedRules(rules);
      setLoadingProgress(null);
      return;
    }

    setLoadedRules([]);
    setLoadingProgress({ loaded: 0, total: rules.length });
    for (let offset = 0; offset < rules.length; offset += BATCH_SIZE) {
      const chunk = rules.slice(offset, offset + BATCH_SIZE);
      await new Promise((r) => window.setTimeout(r, BATCH_DELAY_MS));
      setLoadedRules((prev) => [...prev, ...chunk]);
      setLoadingProgress({ loaded: Math.min(rules.length, offset + chunk.length), total: rules.length });
    }
    setLoadingProgress(null);
  };

  useEffect(() => {
    void loadSourceBatched(sourceKey);
  }, [sourceKey]);

  const inactiveReason: InactiveReason | null = useMemo(() => {
    if (!settings) return null;
    if (sourceKey === 'http' && !settings.protectionSettings.isAdBlockerEnabled) {
      return {
        message: 'Ad Blocking is currently turned off, so HTTP User Rules are not evaluated.',
        linkText: 'Open Ad Blocking',
        route: RouteName.ProtectionAdBlocking,
      };
    }
    if (sourceKey === 'dns' && !settings.dnsSettings.isEnabled) {
      return {
        message: 'DNS Protection is currently turned off, so DNS User Rules are inactive.',
        linkText: 'Open DNS Protection',
        route: RouteName.ProtectionDnsProtection,
      };
    }
    if (sourceKey !== 'http' && sourceKey !== 'dns') {
      const list = settings.filterLists.find((f) => f.id === sourceKey);
      if (list && !list.enabled) {
        return {
          message: `"${list.name}" subscription is disabled. Rules shown below are inactive until enabled.`,
          linkText: list.category === 'dns' ? 'Enable in DNS Blocklists' : 'Enable in Ad Blocking',
          route: list.category === 'dns' ? RouteName.ProtectionDnsFilters : RouteName.ProtectionAdBlocking,
        };
      }
    }
    return null;
  }, [settings, sourceKey]);

  const filteredRules = useMemo(() => {
    const raw = search.trim().toLowerCase();
    const onlyDisabled = raw.includes('status:disabled');
    const onlyEnabled = raw.includes('status:enabled');
    const textQuery = raw.replace('status:disabled', '').replace('status:enabled', '').trim();

    return loadedRules
      .map((rule, index) => ({ rule, index, disabled: disabledSet.has(rule) }))
      .filter(({ rule, disabled }) => {
        if (onlyDisabled && !disabled) return false;
        if (onlyEnabled && disabled) return false;
        if (textQuery && !rule.toLowerCase().includes(textQuery)) return false;
        return true;
      });
  }, [loadedRules, disabledSet, search]);

  if (!settings) return null;

  const isUserScope = sourceKey === 'http' || sourceKey === 'dns';
  const exportFileName =
    sourceKey === 'dns' ? 'sievewire_dns_user_filter.txt' : sourceKey === 'http' ? 'sievewire_user_filter.txt' : `${sourceKey}.txt`;

  const persistUserRules = async (next: string[]) => {
    setAllRules(next);
    setLoadedRules(next);
    setEditorText(next.join('\n'));
    if (isUserScope) {
      await sieveWireBridge.filterEditor.saveUserRules(sourceKey as 'http' | 'dns', next);
    }
  };

  const handleToggleRule = async (rule: string) => {
    const next = new Set(disabledSet);
    if (next.has(rule)) next.delete(rule);
    else next.add(rule);
    setDisabledSet(next);
    await sieveWireBridge.filterEditor.saveDisabledRules(sourceKey, Array.from(next));
  };

  const handleAddRule = async () => {
    const clean = newRule.trim();
    if (!clean) return;
    if (allRules.includes(clean)) {
      setBanner({ tone: 'warning', msg: 'That rule is already in this list.' });
      return;
    }
    await persistUserRules([...allRules, clean]);
    setNewRule('');
    setBanner({ tone: 'success', msg: 'Rule added and persisted.' });
  };

  const handleDeleteRule = async (rule: string) => {
    await persistUserRules(allRules.filter((r) => r !== rule));
  };

  const handleCodeChange = (nextText: string) => {
    setUndoStack((u) => [...u.slice(-60), editorText]);
    setRedoStack([]);
    setEditorText(nextText);
  };

  const handleUndo = () => {
    if (undoStack.length === 0) return;
    const prev = undoStack[undoStack.length - 1];
    setUndoStack((u) => u.slice(0, -1));
    setRedoStack((r) => [editorText, ...r]);
    setEditorText(prev);
  };

  const handleRedo = () => {
    if (redoStack.length === 0) return;
    const next = redoStack[0];
    setRedoStack((r) => r.slice(1));
    setUndoStack((u) => [...u, editorText]);
    setEditorText(next);
  };

  const handleReplaceAll = () => {
    if (!replaceFind) return;
    const next = editorText.split(replaceFind).join(replaceWith);
    handleCodeChange(next);
    setBanner({ tone: 'info', msg: `Replaced occurrences of "${replaceFind}".` });
  };

  const handleSaveCodeEditor = async () => {
    const lines = editorText.split(/\r?\n/).filter((l) => l.length > 0);
    await persistUserRules(lines);
    setBanner({ tone: 'success', msg: `Saved ${lines.length.toLocaleString()} rules to ${exportFileName}.` });
  };

  const handleLoadDemo10k = async () => {
    const demo = [
      '! SieveWire 10,000-rule stress benchmark (batched 2000 / 10ms)',
      '!#if windows',
      '@@||docs.github.com^$document',
      '!#endif',
      ...Array.from({ length: 9996 }, (_, i) => {
        if (i % 7 === 0) return `site-${i}.example.org##.ad-slot-${i % 12}`;
        if (i % 11 === 0) return `||cdn-${i}.tracker.invalid^$third-party,important`;
        if (i % 19 === 0) return `site-${i}.example.org#%#//scriptlet("abort-on-property-read", "ad_${i}")`;
        return `||ads-${i}.metrics.invalid^`;
      }),
    ];
    await loadSourceBatched(sourceKey, demo);
    setBanner({
      tone: 'success',
      msg: `Loaded 10,000 rules in 5 batches (BATCH_SIZE=${BATCH_SIZE}, delay=${BATCH_DELAY_MS}ms).`,
    });
  };

  const handleExport = () => {
    const blob = new Blob([allRules.join('\n')], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = exportFileName;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleImport = async (file: File | undefined) => {
    if (!file) return;
    const text = await file.text();
    const lines = text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    await persistUserRules(lines);
    setBanner({ tone: 'success', msg: `Imported ${lines.length.toLocaleString()} rules from ${file.name}.` });
  };

  // Virtualized slice for list mode
  const viewportH = 420;
  const startIdx = Math.max(0, Math.floor(scrollTop / RULE_ROW_HEIGHT) - 8);
  const endIdx = Math.min(filteredRules.length, Math.ceil((scrollTop + viewportH) / RULE_ROW_HEIGHT) + 8);
  const slice = filteredRules.slice(startIdx, endIdx);
  const codeLines = editorText.split(/\r?\n/);

  return (
    <div className="space-y-4">
      <PageHeader
        title={isDnsRoute ? 'DNS User Rules & Blocklists' : 'User Rules & Filter Editor'}
        subtitle={`Syntax-highlighted AdBlock/DNS editor · Batched loader (${BATCH_SIZE} / ${BATCH_DELAY_MS}ms) · Export: ${exportFileName}`}
        actions={
          <>
            <input
              ref={fileRef}
              type="file"
              accept=".txt,.list"
              className="hidden"
              onChange={(e) => {
                void handleImport(e.target.files?.[0]);
                e.target.value = '';
              }}
            />
            <button
              type="button"
              onClick={() => void handleLoadDemo10k()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] bg-[var(--sw-surface)] text-[var(--sw-ink)] cursor-pointer"
            >
              <Zap className="w-3.5 h-3.5" />
              Load 10,000 Demo Rules
            </button>
            <button
              type="button"
              onClick={() => fileRef.current?.click()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] bg-[var(--sw-surface)] text-[var(--sw-ink)] cursor-pointer"
            >
              <Upload className="w-3.5 h-3.5" />
              Import
            </button>
            <button
              type="button"
              onClick={handleExport}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-[var(--sw-accent)] text-white cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              Export
            </button>
          </>
        }
      />

      {banner && <InlineBanner tone={banner.tone} message={banner.msg} onDismiss={() => setBanner(null)} />}

      {/* InactiveReason clickable banner */}
      {inactiveReason && (
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-xs text-amber-800 dark:text-amber-300">
          <div className="flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0" />
            <span>{inactiveReason.message}</span>
          </div>
          <button
            type="button"
            onClick={() => navigate(inactiveReason.route)}
            className="inline-flex items-center gap-1 font-semibold underline shrink-0 cursor-pointer"
          >
            {inactiveReason.linkText}
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {/* Batch Loading Progress Bar */}
      {loadingProgress && (
        <div className="rounded-xl border border-[var(--sw-border)] bg-[var(--sw-surface)] px-4 py-3 space-y-1.5">
          <div className="flex justify-between text-xs text-[var(--sw-ink-muted)] tabular-nums">
            <span>Loading rules in batches of {BATCH_SIZE}…</span>
            <span>
              {loadingProgress.loaded.toLocaleString()} / {loadingProgress.total.toLocaleString()}
            </span>
          </div>
          <div className="h-1.5 rounded-full bg-[var(--sw-surface-muted)] overflow-hidden">
            <div
              className="h-full bg-[var(--sw-accent)] transition-all"
              style={{ width: `${(loadingProgress.loaded / Math.max(1, loadingProgress.total)) * 100}%` }}
            />
          </div>
        </div>
      )}

      {/* Source Picker + Mode Switch */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="flex items-center gap-2 flex-wrap">
          <select
            value={sourceKey}
            onChange={(e) => setSourceKey(e.target.value)}
            className="px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] bg-[var(--sw-surface)] text-[var(--sw-ink)]"
          >
            <option value="http">HTTP User Rules (sievewire_user_filter.txt)</option>
            <option value="dns">DNS User Rules (sievewire_dns_user_filter.txt)</option>
            {settings.filterLists.map((list) => (
              <option key={list.id} value={list.id}>
                Subscription: {list.name} ({list.enabled ? 'enabled' : 'disabled'})
              </option>
            ))}
          </select>
          <span className="text-xs text-[var(--sw-ink-muted)] tabular-nums">
            {loadedRules.length.toLocaleString()} rules · {disabledSet.size} disabled
          </span>
        </div>

        <div className="inline-flex rounded-lg border border-[var(--sw-border)] bg-[var(--sw-surface)] p-0.5 self-start">
          <button
            type="button"
            onClick={() => setViewMode('list')}
            className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-md text-xs font-medium cursor-pointer ${
              viewMode === 'list' ? 'bg-[var(--sw-accent)] text-white' : 'text-[var(--sw-ink-muted)]'
            }`}
          >
            <List className="w-3.5 h-3.5" />
            Rules List
          </button>
          <button
            type="button"
            onClick={() => setViewMode('code')}
            className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-md text-xs font-medium cursor-pointer ${
              viewMode === 'code' ? 'bg-[var(--sw-accent)] text-white' : 'text-[var(--sw-ink-muted)]'
            }`}
          >
            <Code2 className="w-3.5 h-3.5" />
            Code Editor
          </button>
        </div>
      </div>

      {viewMode === 'list' ? (
        <div className="rounded-xl border border-[var(--sw-border)] bg-[var(--sw-surface)] overflow-hidden">
          <div className="p-3.5 border-b border-[var(--sw-border-subtle)] space-y-2.5">
            {isUserScope && (
              <div className="flex gap-2">
                <input
                  type="text"
                  value={newRule}
                  onChange={(e) => setNewRule(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') void handleAddRule();
                  }}
                  placeholder={
                    sourceKey === 'dns'
                      ? '||example.invalid^$dnsrewrite=NXDOMAIN'
                      : '||ads.example.com^$third-party,important'
                  }
                  className="flex-1 px-3 py-1.5 rounded-lg text-xs font-mono border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
                />
                <button
                  type="button"
                  onClick={() => void handleAddRule()}
                  className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg text-xs font-medium bg-[var(--sw-accent)] text-white cursor-pointer"
                >
                  <Plus className="w-3.5 h-3.5" />
                  Add
                </button>
              </div>
            )}

            <div className="flex items-center gap-2 flex-wrap">
              <div className="relative flex-1 min-w-[220px]">
                <Search className="w-3.5 h-3.5 absolute start-3 top-1/2 -translate-y-1/2 text-[var(--sw-ink-muted)]" />
                <input
                  type="text"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Filter rules… supports status:enabled & status:disabled"
                  className="w-full ps-9 pe-3 py-1.5 rounded-lg text-xs border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
                />
              </div>
              <button
                type="button"
                onClick={() => setSearch('status:enabled')}
                className="px-2 py-1 rounded text-[11px] font-mono border border-[var(--sw-border)] text-[var(--sw-ink-muted)] hover:text-[var(--sw-ink)] cursor-pointer"
              >
                status:enabled
              </button>
              <button
                type="button"
                onClick={() => setSearch('status:disabled')}
                className="px-2 py-1 rounded text-[11px] font-mono border border-[var(--sw-border)] text-[var(--sw-ink-muted)] hover:text-[var(--sw-ink)] cursor-pointer"
              >
                status:disabled
              </button>
              <span className="text-[11px] text-[var(--sw-ink-muted)] tabular-nums">
                {filteredRules.length.toLocaleString()} shown
              </span>
            </div>
          </div>

          <div
            ref={listScrollRef}
            onScroll={(e) => setScrollTop(e.currentTarget.scrollTop)}
            className="overflow-y-auto relative"
            style={{ height: `${viewportH}px` }}
          >
            {filteredRules.length === 0 ? (
              <div className="py-16 text-center text-xs text-[var(--sw-ink-muted)]">No rules match your query.</div>
            ) : (
              <div style={{ height: `${filteredRules.length * RULE_ROW_HEIGHT}px`, position: 'relative' }}>
                {slice.map((item, i) => {
                  const rowIdx = startIdx + i;
                  const isComment = item.rule.trimStart().startsWith('!');
                  return (
                    <div
                      key={`${item.index}-${rowIdx}`}
                      style={{
                        position: 'absolute',
                        top: `${rowIdx * RULE_ROW_HEIGHT}px`,
                        left: 0,
                        right: 0,
                        height: `${RULE_ROW_HEIGHT}px`,
                      }}
                      className={`flex items-center gap-3 px-3 border-b border-[var(--sw-border-subtle)] text-xs font-mono ${
                        item.disabled ? 'opacity-55 bg-[var(--sw-surface-muted)]/40' : ''
                      }`}
                    >
                      <span className="w-12 text-[10px] text-[var(--sw-ink-muted)] text-end tabular-nums shrink-0">
                        {item.index + 1}
                      </span>
                      <div className={`flex-1 min-w-0 truncate ${item.disabled ? 'line-through' : ''}`}>
                        {highlightAdblockLine(item.rule)}
                      </div>
                      {!isComment && (
                        <div className="flex items-center gap-2 shrink-0">
                          <Switch
                            checked={!item.disabled}
                            label={`Toggle rule ${item.index + 1}`}
                            onChange={() => void handleToggleRule(item.rule)}
                          />
                          {isUserScope && (
                            <button
                              type="button"
                              onClick={() => void handleDeleteRule(item.rule)}
                              className="p-1 text-[var(--sw-ink-muted)] hover:text-red-500 cursor-pointer"
                              aria-label="Delete rule"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          )}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      ) : (
        <div className="rounded-xl border border-[var(--sw-border)] bg-[var(--sw-surface)] overflow-hidden">
          {/* Toolbar */}
          <div className="flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 border-b border-[var(--sw-border-subtle)] bg-[var(--sw-surface-muted)]">
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                disabled={undoStack.length === 0}
                onClick={handleUndo}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded text-xs border border-[var(--sw-border)] bg-[var(--sw-surface)] text-[var(--sw-ink)] disabled:opacity-40 cursor-pointer"
              >
                <Undo2 className="w-3.5 h-3.5" />
                Undo
              </button>
              <button
                type="button"
                disabled={redoStack.length === 0}
                onClick={handleRedo}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded text-xs border border-[var(--sw-border)] bg-[var(--sw-surface)] text-[var(--sw-ink)] disabled:opacity-40 cursor-pointer"
              >
                <Redo2 className="w-3.5 h-3.5" />
                Redo
              </button>
            </div>
            <div className="flex items-center gap-1.5 flex-wrap">
              <input
                type="text"
                value={replaceFind}
                onChange={(e) => setReplaceFind(e.target.value)}
                placeholder="Find"
                className="w-28 px-2 py-1 rounded text-xs font-mono border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
              />
              <input
                type="text"
                value={replaceWith}
                onChange={(e) => setReplaceWith(e.target.value)}
                placeholder="Replace"
                className="w-28 px-2 py-1 rounded text-xs font-mono border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
              />
              <button
                type="button"
                onClick={handleReplaceAll}
                className="px-2.5 py-1 rounded text-xs border border-[var(--sw-border)] bg-[var(--sw-surface)] text-[var(--sw-ink)] cursor-pointer"
              >
                Replace All
              </button>
              {isUserScope && (
                <button
                  type="button"
                  onClick={() => void handleSaveCodeEditor()}
                  className="px-3 py-1 rounded text-xs font-medium bg-[var(--sw-accent)] text-white cursor-pointer"
                >
                  Save Rules
                </button>
              )}
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 divide-y lg:divide-y-0 lg:divide-x divide-[var(--sw-border-subtle)]">
            <textarea
              value={editorText}
              onChange={(e) => handleCodeChange(e.target.value)}
              spellCheck={false}
              readOnly={!isUserScope}
              rows={18}
              className="w-full p-3.5 font-mono text-xs leading-6 bg-[var(--sw-canvas)] text-[var(--sw-ink)] focus:outline-none resize-none"
            />
            <div className="p-3.5 bg-[var(--sw-surface)] overflow-auto max-h-[456px] font-mono text-xs leading-6">
              {codeLines.slice(0, 400).map((line, i) => (
                <div key={i} className="flex gap-3 whitespace-pre">
                  <span className="w-8 text-end text-[var(--sw-ink-muted)] select-none tabular-nums shrink-0">
                    {i + 1}
                  </span>
                  <div className="min-w-0">{highlightAdblockLine(line || ' ')}</div>
                </div>
              ))}
              {codeLines.length > 400 && (
                <div className="pt-2 text-[11px] text-[var(--sw-ink-muted)]">
                  Preview capped at first 400 lines ({codeLines.length.toLocaleString()} total).
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

import { useEffect, useMemo, useRef, useState } from 'react';
import { ArrowRight, Search, X } from 'lucide-react';
import { ROUTE_REGISTRY } from '../contracts';
import { useAppStore } from '../store/useAppStore';

export function CommandPalette() {
  const { commandOpen, setCommandOpen, navigate, toggleProtection, setTheme } = useAppStore();
  const [query, setQuery] = useState('');
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (commandOpen) {
      setQuery('');
      window.setTimeout(() => inputRef.current?.focus(), 20);
    }
  }, [commandOpen]);

  const results = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return ROUTE_REGISTRY.slice(0, 14);
    return ROUTE_REGISTRY.filter(
      (r) =>
        r.title.toLowerCase().includes(q) ||
        r.enumName.toLowerCase().includes(q) ||
        r.serviceContract.toLowerCase().includes(q) ||
        r.section.toLowerCase().includes(q)
    ).slice(0, 16);
  }, [query]);

  if (!commandOpen) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-slate-950/55 px-4 pt-20"
      onClick={() => setCommandOpen(false)}
    >
      <div
        className="w-full max-w-lg overflow-hidden rounded-xl shadow-2xl sw-panel"
        onClick={(e) => e.stopPropagation()}
      >
        <div
          className="flex items-center gap-2.5 px-4 py-3"
          style={{ borderBottom: '1px solid var(--sw-border)' }}
        >
          <Search className="h-4 w-4 sw-muted" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Escape') setCommandOpen(false);
              if (e.key === 'Enter' && results[0]) navigate(results[0].route);
            }}
            placeholder="Jump to any route or service contract..."
            className="flex-1 bg-transparent text-sm outline-none"
          />
          <button
            type="button"
            aria-label="Close search"
            onClick={() => setCommandOpen(false)}
            className="rounded p-1 sw-muted hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="max-h-80 overflow-y-auto p-2">
          {!query && (
            <div className="mb-2 border-b pb-2" style={{ borderColor: 'var(--sw-border-subtle)' }}>
              <p className="px-2.5 py-1 text-[11px] font-medium sw-muted">Quick actions</p>
              <div className="grid grid-cols-2 gap-1 px-1">
                <button
                  type="button"
                  onClick={() => {
                    toggleProtection();
                    setCommandOpen(false);
                  }}
                  className="rounded-md px-2.5 py-1.5 text-start text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
                >
                  Toggle Protection
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setTheme('dark');
                    setCommandOpen(false);
                  }}
                  className="rounded-md px-2.5 py-1.5 text-start text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
                >
                  Switch to Dark
                </button>
              </div>
            </div>
          )}

          <p className="px-2.5 py-1 text-[11px] font-medium sw-muted">
            Routes ({results.length})
          </p>
          {results.length === 0 ? (
            <p className="px-3 py-6 text-center text-xs sw-muted">No matching routes.</p>
          ) : (
            results.map((item) => (
              <button
                key={item.route}
                type="button"
                onClick={() => navigate(item.route)}
                className="flex w-full items-center justify-between gap-3 rounded-md px-2.5 py-2 text-start text-xs transition-colors hover:bg-slate-100 dark:hover:bg-slate-800/80"
              >
                <div className="min-w-0">
                  <p className="truncate font-medium">{item.title}</p>
                  <p className="truncate font-mono text-[11px] sw-muted">
                    {item.enumName} · {item.serviceContract}
                  </p>
                </div>
                <ArrowRight className="h-3.5 w-3.5 shrink-0 sw-muted" />
              </button>
            ))
          )}
        </div>
      </div>
    </div>
  );
}

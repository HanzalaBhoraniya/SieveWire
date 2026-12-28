import { ReactNode, useMemo, useRef, useState } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  Download,
  Info,
  Plus,
  Search,
  Trash2,
  Upload,
  X,
} from 'lucide-react';

export function Switch({
  checked,
  onChange,
  disabled,
  label,
}: {
  checked: boolean;
  onChange: (next: boolean) => void;
  disabled?: boolean;
  label?: string;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full border transition-colors ${
        checked
          ? 'bg-[var(--sw-accent)] border-[var(--sw-accent)]'
          : 'bg-[var(--sw-surface-muted)] border-[var(--sw-border)]'
      } ${disabled ? 'opacity-50 cursor-not-allowed' : 'cursor-pointer'}`}
    >
      <span
        className={`inline-block h-3.5 w-3.5 rounded-full bg-white shadow-sm transition-transform ${
          checked ? 'translate-x-[18px] rtl:-translate-x-[18px]' : 'translate-x-[2px] rtl:-translate-x-[2px]'
        }`}
      />
    </button>
  );
}

export function InlineBanner({
  tone = 'info',
  title,
  message,
  onDismiss,
}: {
  tone?: 'error' | 'warning' | 'info' | 'success';
  title?: string;
  message: string;
  onDismiss?: () => void;
}) {
  const styles = {
    error: 'bg-red-500/10 border-red-500/25 text-red-700 dark:text-red-300',
    warning: 'bg-amber-500/10 border-amber-500/25 text-amber-800 dark:text-amber-300',
    info: 'bg-blue-500/10 border-blue-500/25 text-blue-800 dark:text-blue-300',
    success: 'bg-emerald-500/10 border-emerald-500/25 text-emerald-800 dark:text-emerald-300',
  }[tone];

  const Icon =
    tone === 'error'
      ? AlertCircle
      : tone === 'warning'
      ? AlertTriangle
      : tone === 'success'
      ? CheckCircle2
      : Info;

  return (
    <div className={`flex items-start gap-2.5 rounded-lg border px-3.5 py-2.5 text-sm ${styles}`}>
      <Icon className="w-4 h-4 shrink-0 mt-0.5" />
      <div className="flex-1 min-w-0">
        {title && <div dir="auto" className="font-semibold text-xs mb-0.5">{title}</div>}
        <div dir="auto" className="text-xs leading-relaxed break-words">{message}</div>
      </div>
      {onDismiss && (
        <button
          type="button"
          onClick={onDismiss}
          className="p-0.5 rounded opacity-70 hover:opacity-100 transition-opacity"
          aria-label="Dismiss"
        >
          <X className="w-3.5 h-3.5" />
        </button>
      )}
    </div>
  );
}

export function PageHeader({
  title,
  subtitle,
  actions,
}: {
  title: string;
  subtitle?: string;
  actions?: ReactNode;
}) {
  return (
    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-4 border-b border-[var(--sw-border-subtle)]">
      <div className="min-w-0">
        <h1 dir="auto" className="text-xl font-semibold tracking-tight text-[var(--sw-ink)]">{title}</h1>
        {subtitle && (
          <p dir="auto" className="text-sm text-[var(--sw-ink-muted)] mt-0.5 leading-relaxed">{subtitle}</p>
        )}
      </div>
      {actions && <div className="flex items-center gap-2 shrink-0 flex-wrap">{actions}</div>}
    </div>
  );
}

export function SectionCard({
  title,
  description,
  actions,
  children,
  className = '',
}: {
  title?: string;
  description?: string;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section
      className={`rounded-xl border border-[var(--sw-border)] bg-[var(--sw-surface)] overflow-hidden ${className}`}
    >
      {(title || description || actions) && (
        <div className="flex items-start justify-between gap-3 px-4 py-3.5 border-b border-[var(--sw-border-subtle)]">
          <div className="min-w-0">
            {title && <h2 dir="auto" className="text-sm font-semibold text-[var(--sw-ink)]">{title}</h2>}
            {description && (
              <p dir="auto" className="text-xs text-[var(--sw-ink-muted)] mt-0.5 leading-relaxed">
                {description}
              </p>
            )}
          </div>
          {actions && <div className="shrink-0 flex items-center gap-2">{actions}</div>}
        </div>
      )}
      <div className="p-4">{children}</div>
    </section>
  );
}

export function SettingRow({
  title,
  description,
  control,
  meta,
}: {
  title: string;
  description?: string;
  control: ReactNode;
  meta?: ReactNode;
}) {
  return (
    <div className="flex items-start justify-between gap-4 py-3 border-b border-[var(--sw-border-subtle)] last:border-b-0 last:pb-0 first:pt-0">
      <div className="min-w-0 flex-1">
        <div dir="auto" className="text-sm font-medium text-[var(--sw-ink)]">{title}</div>
        {description && (
          <p dir="auto" className="text-xs text-[var(--sw-ink-muted)] mt-0.5 leading-relaxed">{description}</p>
        )}
        {meta && <div className="mt-2">{meta}</div>}
      </div>
      <div className="shrink-0 pt-0.5">{control}</div>
    </div>
  );
}

export function ConfirmDialog({
  open,
  title,
  description,
  confirmLabel = 'Confirm',
  cancelLabel = 'Cancel',
  destructive = false,
  onConfirm,
  onCancel,
  children,
}: {
  open: boolean;
  title: string;
  description: string;
  confirmLabel?: string;
  cancelLabel?: string;
  destructive?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
  children?: ReactNode;
}) {
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/50 backdrop-blur-[1px]">
      <div
        role="dialog"
        aria-modal="true"
        className="w-full max-w-md rounded-xl border border-[var(--sw-border)] bg-[var(--sw-surface)] shadow-xl overflow-hidden"
      >
        <div className="p-5">
          <h3 dir="auto" className="text-base font-semibold text-[var(--sw-ink)]">{title}</h3>
          <p dir="auto" className="text-sm text-[var(--sw-ink-muted)] mt-1.5 leading-relaxed">{description}</p>
          {children && <div className="mt-3">{children}</div>}
        </div>
        <div className="flex items-center justify-end gap-2 px-5 py-3 border-t border-[var(--sw-border-subtle)] bg-[var(--sw-surface-muted)]">
          <button
            type="button"
            onClick={onCancel}
            className="px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] bg-[var(--sw-surface)] text-[var(--sw-ink)] hover:bg-[var(--sw-canvas)] transition-colors cursor-pointer"
          >
            {cancelLabel}
          </button>
          <button
            type="button"
            onClick={onConfirm}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium text-white transition-opacity hover:opacity-90 cursor-pointer ${
              destructive ? 'bg-red-600' : 'bg-[var(--sw-accent)]'
            }`}
          >
            {confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}

export function DomainListEditor({
  title,
  description,
  placeholder = 'example.com',
  domains,
  onSave,
  validate,
  exportFilename = 'sievewire-domains.txt',
}: {
  title: string;
  description: string;
  placeholder?: string;
  domains: string[];
  onSave: (next: string[]) => Promise<void>;
  validate?: (value: string) => { valid: boolean; error?: string };
  exportFilename?: string;
}) {
  const [input, setInput] = useState('');
  const [search, setSearch] = useState('');
  const [error, setError] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement | null>(null);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return domains;
    return domains.filter((d) => d.toLowerCase().includes(q));
  }, [domains, search]);

  const handleAdd = async () => {
    const value = input.trim();
    if (!value) {
      setError('Enter a value before adding.');
      return;
    }
    if (validate) {
      const check = validate(value);
      if (!check.valid) {
        setError(check.error ?? 'Invalid entry.');
        return;
      }
    }
    if (domains.includes(value)) {
      setError('Entry already exists in this list.');
      return;
    }
    setError(null);
    await onSave([...domains, value]);
    setInput('');
  };

  const handleRemove = async (value: string) => {
    await onSave(domains.filter((d) => d !== value));
  };

  const handleExport = () => {
    const blob = new Blob([domains.join('\n')], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = exportFilename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleImport = async (file: File | undefined) => {
    if (!file) return;
    const text = await file.text();
    const lines = text
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith('#'));
    const validLines: string[] = [];
    for (const line of lines) {
      if (validate && !validate(line).valid) continue;
      if (!domains.includes(line) && !validLines.includes(line)) {
        validLines.push(line);
      }
    }
    if (validLines.length === 0) {
      setError('No new valid entries found in the imported file.');
      return;
    }
    setError(null);
    await onSave([...domains, ...validLines]);
  };

  return (
    <SectionCard
      title={title}
      description={description}
      actions={
        <div className="flex items-center gap-1.5">
          <input
            ref={fileRef}
            type="file"
            accept=".txt,.list,.csv"
            className="hidden"
            onChange={(e) => {
              void handleImport(e.target.files?.[0]);
              e.target.value = '';
            }}
          />
          <button
            type="button"
            onClick={() => fileRef.current?.click()}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] hover:bg-[var(--sw-surface-muted)] cursor-pointer"
          >
            <Upload className="w-3.5 h-3.5" />
            Import
          </button>
          <button
            type="button"
            onClick={handleExport}
            disabled={domains.length === 0}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] hover:bg-[var(--sw-surface-muted)] disabled:opacity-40 cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            Export
          </button>
        </div>
      }
    >
      <div className="space-y-3">
        <div className="flex gap-2">
          <input
            type="text"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') void handleAdd();
            }}
            placeholder={placeholder}
            className="flex-1 min-w-0 px-3 py-1.5 rounded-lg text-sm border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)] focus:outline-none focus:ring-1 focus:ring-[var(--sw-accent)]"
          />
          <button
            type="button"
            onClick={() => void handleAdd()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-[var(--sw-accent)] text-white hover:opacity-90 cursor-pointer shrink-0"
          >
            <Plus className="w-3.5 h-3.5" />
            Add
          </button>
        </div>

        {error && <InlineBanner tone="error" message={error} onDismiss={() => setError(null)} />}

        <div className="flex items-center justify-between gap-2">
          <div className="relative flex-1 max-w-xs">
            <Search className="w-3.5 h-3.5 absolute start-2.5 top-1/2 -translate-y-1/2 text-[var(--sw-ink-muted)]" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter list..."
              className="w-full ps-8 pe-3 py-1 rounded-lg text-xs border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)] focus:outline-none"
            />
          </div>
          <span className="text-xs text-[var(--sw-ink-muted)] tabular-nums">
            {filtered.length} of {domains.length}
          </span>
        </div>

        {filtered.length === 0 ? (
          <div className="rounded-lg border border-dashed border-[var(--sw-border)] py-6 text-center text-xs text-[var(--sw-ink-muted)]">
            {domains.length === 0 ? 'No entries yet.' : 'No entries match your filter.'}
          </div>
        ) : (
          <ul className="divide-y divide-[var(--sw-border-subtle)] border border-[var(--sw-border)] rounded-lg overflow-hidden">
            {filtered.map((d) => (
              <li
                key={d}
                className="flex items-center justify-between gap-2 px-3 py-2 text-xs bg-[var(--sw-surface)] hover:bg-[var(--sw-surface-muted)]"
              >
                <span className="font-mono text-[var(--sw-ink)] truncate">{d}</span>
                <button
                  type="button"
                  onClick={() => void handleRemove(d)}
                  className="p-1 rounded text-[var(--sw-ink-muted)] hover:text-red-500 transition-colors cursor-pointer"
                  aria-label={`Remove ${d}`}
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </li>
            ))}
          </ul>
        )}
      </div>
    </SectionCard>
  );
}

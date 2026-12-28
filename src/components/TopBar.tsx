import { Globe, Menu, Monitor, Moon, Search, Sun } from 'lucide-react';
import { getRouteMeta, ThemePreference } from '../contracts';
import { SUPPORTED_LOCALES, t } from '../i18n/locales';
import { useAppStore } from '../store/useAppStore';

const THEME_OPTIONS: { value: ThemePreference; label: string; icon: typeof Sun }[] = [
  { value: 'light', label: 'Light theme', icon: Sun },
  { value: 'dark', label: 'Dark theme', icon: Moon },
  { value: 'system', label: 'System theme', icon: Monitor },
];

export function TopBar() {
  const {
    activeRoute,
    settings,
    setMobileNavOpen,
    setCommandOpen,
    setTheme,
    setLocale,
  } = useAppStore();

  const meta = getRouteMeta(activeRoute);
  const theme = settings?.generalSettings.theme ?? 'system';
  const locale = settings?.generalSettings.locale ?? 'en';

  return (
    <header
      className="sticky top-0 z-30 flex h-14 items-center justify-between gap-4 px-4 sm:px-6"
      style={{
        backgroundColor: 'var(--sw-surface)',
        borderBottom: '1px solid var(--sw-border)',
      }}
    >
      {/* Left: Mobile menu + Page title */}
      <div className="flex min-w-0 items-center gap-3">
        <button
          type="button"
          aria-label="Open navigation"
          onClick={() => setMobileNavOpen(true)}
          className="rounded-md p-1.5 sw-muted hover:bg-slate-100 lg:hidden dark:hover:bg-slate-800"
        >
          <Menu className="h-4 w-4" />
        </button>
        <div className="flex min-w-0 items-baseline gap-2">
          <h1 className="truncate text-[14px] font-semibold tracking-tight">{meta.title}</h1>
          <span className="hidden font-mono text-[11px] sw-muted sm:inline">
            #{meta.route}
          </span>
        </div>
      </div>

      {/* Right: Quick search trigger + Theme + Language */}
      <div className="flex shrink-0 items-center gap-2">
        <button
          type="button"
          onClick={() => setCommandOpen(true)}
          className="inline-flex h-8 items-center gap-2 rounded-md border px-2.5 text-xs sw-muted transition-colors hover:text-slate-900 dark:hover:text-slate-100"
          style={{
            borderColor: 'var(--sw-border)',
            backgroundColor: 'var(--sw-canvas)',
          }}
        >
          <Search className="h-3.5 w-3.5" />
          <span className="hidden md:inline max-w-[160px] truncate">
            {t(locale, 'search.placeholder', 'Search routes...')}
          </span>
          <kbd className="hidden rounded border px-1 py-0.5 font-mono text-[10px] sm:inline" style={{ borderColor: 'var(--sw-border)' }}>
            ⌘K
          </kbd>
        </button>

        {/* Theme Switcher: Light / Dark / System */}
        <div
          className="flex h-8 items-center rounded-md border p-0.5"
          style={{ borderColor: 'var(--sw-border)', backgroundColor: 'var(--sw-canvas)' }}
          role="group"
          aria-label="Color theme"
        >
          {THEME_OPTIONS.map((opt) => {
            const Icon = opt.icon;
            const active = theme === opt.value;
            return (
              <button
                key={opt.value}
                type="button"
                title={opt.label}
                aria-label={opt.label}
                aria-pressed={active}
                onClick={() => setTheme(opt.value)}
                className={`flex h-7 w-7 items-center justify-center rounded transition-colors ${
                  active
                    ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-800 dark:text-slate-100'
                    : 'text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
              </button>
            );
          })}
        </div>

        {/* Language selector (38 locales incl. RTL) */}
        <label className="relative flex h-8 items-center">
          <Globe className="pointer-events-none absolute start-2 h-3.5 w-3.5 sw-muted" />
          <select
            aria-label="Select language"
            value={locale}
            onChange={(e) => setLocale(e.target.value)}
            className="h-8 rounded-md border bg-transparent ps-7 pe-2 text-xs outline-none focus:border-blue-500"
            style={{
              borderColor: 'var(--sw-border)',
              backgroundColor: 'var(--sw-canvas)',
            }}
          >
            {SUPPORTED_LOCALES.map((loc) => (
              <option key={loc.code} value={loc.code} className="bg-white text-slate-900 dark:bg-slate-900 dark:text-slate-100">
                {loc.code.toUpperCase()}{loc.rtl ? ' (RTL)' : ''} — {loc.name}
              </option>
            ))}
          </select>
        </label>
      </div>
    </header>
  );
}

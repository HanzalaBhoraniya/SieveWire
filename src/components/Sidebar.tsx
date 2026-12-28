import {
  Activity,
  BarChart3,
  Globe,
  Home,
  Laptop,
  PanelLeftClose,
  PanelLeftOpen,
  Settings,
  Shield,
  X,
} from 'lucide-react';
import { ProtectionState, ROUTE_MAP, SIDEBAR_SECTIONS, SidebarSectionId } from '../contracts';
import { t, TranslationKey } from '../i18n/locales';
import { useAppStore } from '../store/useAppStore';

const SECTION_ICONS: Record<SidebarSectionId, typeof Home> = {
  home: Home,
  protection: Shield,
  'dns-tunnel': Globe,
  apps: Laptop,
  statistics: BarChart3,
  'filtering-log': Activity,
  settings: Settings,
};

export function Sidebar() {
  const {
    activeRoute,
    sidebarCollapsed,
    mobileNavOpen,
    protectionState,
    settings,
    bridgeMode,
    navigate,
    toggleSidebarCollapsed,
    setMobileNavOpen,
  } = useAppStore();

  const locale = settings?.generalSettings.locale ?? 'en';
  const activeMeta = ROUTE_MAP.get(activeRoute);
  const activeSection = activeMeta?.section ?? 'home';
  const isProtecting = protectionState === ProtectionState.Filter;

  const renderContent = (isMobile: boolean) => {
    const collapsed = !isMobile && sidebarCollapsed;
    return (
      <div
        className="flex h-full flex-col justify-between"
        style={{
          backgroundColor: 'var(--sw-surface)',
          borderInlineEnd: '1px solid var(--sw-border)',
        }}
      >
        <div>
          {/* Brand Header */}
          <div
            className={`flex h-14 items-center ${collapsed ? 'justify-center px-2' : 'justify-between px-4'}`}
            style={{ borderBottom: '1px solid var(--sw-border)' }}
          >
            <button
              type="button"
              onClick={() => navigate(SIDEBAR_SECTIONS[0].defaultRoute)}
              className="flex items-center gap-2.5 text-start focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600 rounded-md"
            >
              <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md bg-slate-900 text-white dark:bg-blue-600">
                <svg viewBox="0 0 24 24" className="h-4 w-4" fill="none" stroke="currentColor" strokeWidth="2.2">
                  <path d="M12 3l7 3v5.5c0 4.5-3 8.1-7 9.5-4-1.4-7-5-7-9.5V6l7-3z" />
                  <path d="M8.8 12l2.2 2.2L15.6 9.6" />
                </svg>
              </div>
              {!collapsed && (
                <span className="text-[15px] font-semibold tracking-tight whitespace-nowrap">
                  SieveWire
                </span>
              )}
            </button>

            {isMobile ? (
              <button
                type="button"
                aria-label="Close navigation"
                onClick={() => setMobileNavOpen(false)}
                className="rounded-md p-1.5 sw-muted hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <X className="h-4 w-4" />
              </button>
            ) : (
              !collapsed && (
                <button
                  type="button"
                  aria-label="Collapse sidebar"
                  onClick={toggleSidebarCollapsed}
                  className="rounded-md p-1 sw-muted hover:bg-slate-100 hover:text-slate-900 dark:hover:bg-slate-800 dark:hover:text-slate-100"
                >
                  <PanelLeftClose className="h-4 w-4" />
                </button>
              )
            )}
          </div>

          {collapsed && (
            <div className="mt-2 flex justify-center">
              <button
                type="button"
                aria-label="Expand sidebar"
                onClick={toggleSidebarCollapsed}
                className="rounded-md p-1.5 sw-muted hover:bg-slate-100 hover:text-slate-900 dark:hover:bg-slate-800 dark:hover:text-slate-100"
              >
                <PanelLeftOpen className="h-4 w-4" />
              </button>
            </div>
          )}

          {/* Primary Sections */}
          <nav className={`mt-3 space-y-0.5 ${collapsed ? 'px-2' : 'px-2.5'}`} aria-label="Primary navigation">
            {SIDEBAR_SECTIONS.map((sec) => {
              const Icon = SECTION_ICONS[sec.id];
              const isActive = activeSection === sec.id;
              const label = t(locale, sec.labelKey as TranslationKey, sec.defaultLabel);
              return (
                <button
                  key={sec.id}
                  type="button"
                  title={collapsed ? label : undefined}
                  onClick={() => navigate(sec.defaultRoute)}
                  className={`flex w-full items-center ${
                    collapsed ? 'justify-center px-0' : 'gap-2.5 px-2.5'
                  } h-9 rounded-md text-[13px] font-medium transition-colors whitespace-nowrap ${
                    isActive
                      ? 'bg-slate-100 text-slate-950 dark:bg-slate-800/90 dark:text-slate-50'
                      : 'text-slate-600 hover:bg-slate-100/70 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800/50 dark:hover:text-slate-100'
                  }`}
                >
                  <Icon
                    className={`h-4 w-4 shrink-0 ${
                      isActive ? 'text-blue-600 dark:text-blue-400' : 'text-slate-400 dark:text-slate-500'
                    }`}
                  />
                  {!collapsed && <span className="truncate">{label}</span>}
                </button>
              );
            })}
          </nav>
        </div>

        {/* Bottom Live Protection Status */}
        <div
          className={`p-3 ${collapsed ? 'flex justify-center' : ''}`}
          style={{ borderTop: '1px solid var(--sw-border)' }}
        >
          {collapsed ? (
            <span
              title={`Protection: ${protectionState}`}
              className={`inline-block h-2.5 w-2.5 rounded-full ${
                isProtecting ? 'bg-emerald-500' : 'bg-slate-400 dark:bg-slate-600'
              }`}
            />
          ) : (
            <div className="space-y-1 text-xs">
              <div className="flex items-center justify-between">
                <span className="flex items-center gap-2 font-medium">
                  <span
                    className={`inline-block h-2 w-2 rounded-full ${
                      isProtecting ? 'bg-emerald-500' : 'bg-slate-400 dark:bg-slate-600'
                    }`}
                  />
                  <span>{isProtecting ? 'Protected' : 'Stopped'}</span>
                </span>
                <span className="font-mono text-[11px] sw-muted">
                  {settings?.networkSettings.filteringMode ?? 'Wintun'}
                </span>
              </div>
              <p className="font-mono text-[11px] sw-muted">
                {bridgeMode === 'mock' ? 'Mock IPC · local' : 'Named Pipe IPC'}
              </p>
            </div>
          )}
        </div>
      </div>
    );
  };

  return (
    <>
      <aside
        className={`hidden shrink-0 transition-[width] duration-150 lg:block ${
          sidebarCollapsed ? 'w-14' : 'w-56'
        }`}
      >
        <div className="sticky top-0 h-screen">{renderContent(false)}</div>
      </aside>

      {mobileNavOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div className="fixed inset-0 bg-slate-950/50" onClick={() => setMobileNavOpen(false)} />
          <div className="relative z-10 h-full w-60 max-w-[80vw]">{renderContent(true)}</div>
        </div>
      )}
    </>
  );
}

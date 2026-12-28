import { useEffect } from 'react';
import { RouteName } from './contracts';
import { useAppStore } from './store/useAppStore';
import { Sidebar } from './components/Sidebar';
import { TopBar } from './components/TopBar';
import { CommandPalette } from './components/CommandPalette';
import { HomeView } from './components/HomeView';
import { RoutePlaceholderView } from './components/RoutePlaceholderView';

export default function App() {
  const { initialized, activeRoute, settings, hydrate, setCommandOpen, setTheme } = useAppStore();

  useEffect(() => {
    void hydrate();
  }, [hydrate]);

  // Global Cmd/Ctrl+K shortcut for quick route navigation
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setCommandOpen(true);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [setCommandOpen]);

  // React to OS theme changes when preference is "system"
  useEffect(() => {
    if (settings?.generalSettings.theme !== 'system') return;
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    const handler = () => void setTheme('system');
    mq.addEventListener('change', handler);
    return () => mq.removeEventListener('change', handler);
  }, [settings?.generalSettings.theme, setTheme]);

  if (!initialized) {
    return (
      <div className="flex min-h-screen items-center justify-center text-sm sw-muted">
        Loading SieveWire…
      </div>
    );
  }

  return (
    <div className="flex min-h-screen">
      <Sidebar />
      <div className="flex min-w-0 flex-1 flex-col">
        <TopBar />
        <main className="mx-auto w-full max-w-[1220px] flex-1 px-4 py-6 sm:px-6 lg:px-8">
          {activeRoute === RouteName.Home ? (
            <HomeView />
          ) : (
            <RoutePlaceholderView route={activeRoute} />
          )}
        </main>
      </div>
      <CommandPalette />
    </div>
  );
}

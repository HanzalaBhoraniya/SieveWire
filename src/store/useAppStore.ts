import { create } from 'zustand';
import {
  CommonStatistics,
  InterceptionMode,
  Period,
  ProtectionState,
  RouteName,
  SieveWireSettings,
  ThemePreference,
  sieveWireBridge,
} from '../contracts';
import { isRtlLocale } from '../i18n/locales';

interface AppStoreState {
  initialized: boolean;
  activeRoute: RouteName;
  sidebarCollapsed: boolean;
  mobileNavOpen: boolean;
  commandOpen: boolean;
  wizardOpen: boolean;
  selectedAppUid: string | null;
  selectedDnsUid: string | null;
  protectionState: ProtectionState;
  settings: SieveWireSettings | null;
  stats: CommonStatistics | null;
  bridgeMode: 'mock' | 'tauri-ipc';

  hydrate: () => Promise<void>;
  navigate: (route: RouteName) => void;
  setSidebarCollapsed: (collapsed: boolean) => void;
  toggleSidebarCollapsed: () => void;
  setMobileNavOpen: (open: boolean) => void;
  setCommandOpen: (open: boolean) => void;
  setWizardOpen: (open: boolean) => void;
  setSelectedAppUid: (uid: string | null) => void;
  setSelectedDnsUid: (uid: string | null) => void;

  toggleProtection: () => Promise<void>;
  setInterceptionMode: (mode: InterceptionMode) => Promise<void>;
  toggleWireGuard: () => Promise<void>;
  setTheme: (theme: ThemePreference) => Promise<void>;
  setLocale: (locale: string) => Promise<void>;
}

let unsubscribeEvents: (() => void) | null = null;

function applyThemeToDocument(theme: ThemePreference): void {
  if (typeof window === 'undefined') return;
  const root = document.documentElement;
  const prefersDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
  const useDark = theme === 'dark' || (theme === 'system' && prefersDark);
  root.classList.toggle('dark', useDark);
}

function applyLocaleToDocument(locale: string): void {
  if (typeof document === 'undefined') return;
  document.documentElement.lang = locale;
  document.documentElement.dir = isRtlLocale(locale) ? 'rtl' : 'ltr';
}

export const useAppStore = create<AppStoreState>((set, get) => ({
  initialized: false,
  activeRoute: RouteName.Home,
  sidebarCollapsed: false,
  mobileNavOpen: false,
  commandOpen: false,
  wizardOpen: false,
  selectedAppUid: null,
  selectedDnsUid: null,
  protectionState: ProtectionState.Filter,
  settings: null,
  stats: null,
  bridgeMode: sieveWireBridge.mode,

  hydrate: async () => {
    const [protectionState, settings, stats] = await Promise.all([
      sieveWireBridge.protection.getState(),
      sieveWireBridge.settings.getEntireSettings(),
      sieveWireBridge.statistics.getCommonStatistic(Period.Day),
    ]);

    applyThemeToDocument(settings.generalSettings.theme);
    applyLocaleToDocument(settings.generalSettings.locale);

    set({
      initialized: true,
      protectionState,
      settings,
      stats,
    });

    if (!unsubscribeEvents) {
      unsubscribeEvents = sieveWireBridge.events.subscribe(async (event) => {
        if (event.type === 'ProtectionStateChanged') {
          set({ protectionState: event.state });
        } else if (event.type === 'StatisticsUpdated') {
          set({ stats: event.stats });
        } else {
          const nextSettings = await sieveWireBridge.settings.getEntireSettings();
          applyThemeToDocument(nextSettings.generalSettings.theme);
          applyLocaleToDocument(nextSettings.generalSettings.locale);
          set({ settings: nextSettings });
        }
      });
    }
  },

  navigate: (route) => set({ activeRoute: route, mobileNavOpen: false, commandOpen: false }),
  setSidebarCollapsed: (collapsed) => set({ sidebarCollapsed: collapsed }),
  toggleSidebarCollapsed: () => set((s) => ({ sidebarCollapsed: !s.sidebarCollapsed })),
  setMobileNavOpen: (open) => set({ mobileNavOpen: open }),
  setCommandOpen: (open) => set({ commandOpen: open }),
  setWizardOpen: (open) => set({ wizardOpen: open }),
  setSelectedAppUid: (uid) => set({ selectedAppUid: uid }),
  setSelectedDnsUid: (uid) => set({ selectedDnsUid: uid }),

  toggleProtection: async () => {
    const current = get().protectionState;
    if (current === ProtectionState.Filter) {
      await sieveWireBridge.protection.stop();
    } else {
      await sieveWireBridge.protection.start();
    }
  },

  setInterceptionMode: async (mode) => {
    await sieveWireBridge.protection.setInterceptionMode(mode);
  },

  toggleWireGuard: async () => {
    const current = get().settings?.wireGuardSettings.enabled ?? false;
    await sieveWireBridge.wireGuard.toggleEnabled(!current);
  },

  setTheme: async (theme) => {
    applyThemeToDocument(theme);
    await sieveWireBridge.settings.setGeneralSettings({ theme });
  },

  setLocale: async (locale) => {
    applyLocaleToDocument(locale);
    await sieveWireBridge.settings.setGeneralSettings({ locale });
  },
}));

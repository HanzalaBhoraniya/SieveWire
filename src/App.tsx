import { Suspense, lazy, useEffect } from 'react';
import { RouteName } from './contracts';
import { useAppStore } from './store/useAppStore';
import { Sidebar } from './components/Sidebar';
import { TopBar } from './components/TopBar';
import { CommandPalette } from './components/CommandPalette';
import { HomeView } from './components/HomeView';
import { RoutePlaceholderView } from './components/RoutePlaceholderView';
import { OnboardingWizard } from './components/OnboardingWizard';

const ProtectionHubView = lazy(() =>
  import('./components/views/ProtectionHubView').then((m) => ({ default: m.ProtectionHubView }))
);
const TrackingStealthView = lazy(() =>
  import('./components/views/TrackingStealthView').then((m) => ({ default: m.TrackingStealthView }))
);
const DnsProtectionView = lazy(() =>
  import('./components/views/DnsProtectionView').then((m) => ({ default: m.DnsProtectionView }))
);
const AntiDpiAndTunnelView = lazy(() =>
  import('./components/views/AntiDpiAndTunnelView').then((m) => ({ default: m.AntiDpiAndTunnelView }))
);
const AppsManagementView = lazy(() =>
  import('./components/views/AppsManagementView').then((m) => ({ default: m.AppsManagementView }))
);
const SettingsSuiteView = lazy(() =>
  import('./components/views/SettingsSuiteView').then((m) => ({ default: m.SettingsSuiteView }))
);
const FilteringLogView = lazy(() =>
  import('./components/views/FilteringLogView').then((m) => ({ default: m.FilteringLogView }))
);
const FilterRulesEditorView = lazy(() =>
  import('./components/views/FilterRulesEditorView').then((m) => ({ default: m.FilterRulesEditorView }))
);
const ExtensionsManagerView = lazy(() =>
  import('./components/views/ExtensionsManagerView').then((m) => ({ default: m.ExtensionsManagerView }))
);
const StatisticsView = lazy(() =>
  import('./components/views/StatisticsView').then((m) => ({ default: m.StatisticsView }))
);

function renderRoute(route: RouteName) {
  switch (route) {
    case RouteName.Home:
      return <HomeView />;

    // Protection Hub & Modules
    case RouteName.Protection:
    case RouteName.ProtectionAdBlocking:
    case RouteName.ProtectionLanguageSpecificAdBlocking:
    case RouteName.ProtectionAnnoyanceBlocking:
    case RouteName.ProtectionBrowsingSecurity:
    case RouteName.ProtectionParentalControl:
    case RouteName.ProtectionParentalControlAllowlist:
    case RouteName.ProtectionParentalControlBlocklist:
      return <ProtectionHubView route={route} />;

    // Tracking Protection / Stealth Mode
    case RouteName.ProtectionTrackingProtection:
    case RouteName.ProtectionTrackingProtectionCustomSettings:
    case RouteName.ProtectionSelfDestructionFirstPartyCookies:
    case RouteName.ProtectionSelfDestructionThirdPartyCookies:
    case RouteName.ProtectionHideRefererFromThirdParties:
    case RouteName.ProtectionHideYourUserAgent:
    case RouteName.ProtectionMaskYourIpAddress:
      return <TrackingStealthView route={route} />;

    // DNS Protection
    case RouteName.ProtectionDnsProtection:
    case RouteName.ProtectionDnsServer:
    case RouteName.ProtectionDnsServerDetails:
    case RouteName.ProtectionEditDnsServer:
    case RouteName.ProtectionDnsFilters:
    case RouteName.ProtectionDnsAllowlist:
    case RouteName.ProtectionDnsBlocklist:
      return <DnsProtectionView route={route} />;

    // Anti-DPI & WireGuard Tunnel
    case RouteName.ProtectionProtectAgainstDpi:
    case RouteName.ProtectionProtectAgainstDpiClientHelloSplit:
    case RouteName.ProtectionProtectAgainstDpiHttpSplit:
    case RouteName.ProtectionTunnel:
      return <AntiDpiAndTunnelView route={route} />;

    // Apps Management
    case RouteName.AppsManagement:
    case RouteName.AppsManagementSeparateApp:
      return <AppsManagementView route={route} />;

    // Settings, Windows Privacy, Advanced & Updates
    case RouteName.Settings:
    case RouteName.SettingsApp:
    case RouteName.SettingsNetwork:
    case RouteName.SettingsNetworkDriver:
    case RouteName.SettingsHttpsFiltering:
    case RouteName.SettingsWebsiteAllowlist:
    case RouteName.SettingsWebsiteEvExclusions:
    case RouteName.SettingsFilterEvCertificate:
    case RouteName.SettingsAppFilterProxy:
    case RouteName.SettingsWindowsPrivacy:
    case RouteName.SettingsAdvanced:
    case RouteName.SettingsAdvancedExcludeAppsFromFiltering:
    case RouteName.SettingsAdvancedExcludeIpRangesFromFiltering:
    case RouteName.SettingsAdvancedTcpKeepaliveForOutgoingSockets:
    case RouteName.SettingsAdvancedFragmentationDelay:
    case RouteName.SettingsAdvancedUseFallbackDnsServers:
    case RouteName.SettingsAdvancedCustomBootstrapAddresses:
    case RouteName.SettingsAdvancedBlockingModeForDnsRules:
    case RouteName.SettingsAdvancedExcludedWifiNetworks:
    case RouteName.SettingsAdvancedFilterSecureDns:
    case RouteName.SettingsImport:
    case RouteName.Updates:
    case RouteName.SettingsAbout:
      return <SettingsSuiteView route={route} />;

    // Phase 3 Power-User Views
    case RouteName.FilteringLog:
      return <FilteringLogView />;

    case RouteName.ProtectionAdBlockingUserRules:
    case RouteName.ProtectionAdBlockingUserRulesAddOrEdit:
    case RouteName.ProtectionDnsUserRules:
    case RouteName.ProtectionDnsUserRulesAddOrEdit:
      return <FilterRulesEditorView route={route} />;

    case RouteName.ProtectionExtensions:
      return <ExtensionsManagerView />;

    case RouteName.Statistics:
    case RouteName.StatisticsApps:
    case RouteName.StatisticsApp:
    case RouteName.StatisticsExecutables:
    case RouteName.StatisticsExecutable:
    case RouteName.StatisticsCompanies:
    case RouteName.StatisticsCompany:
    case RouteName.StatisticsDomains:
    case RouteName.StatisticsDomain:
    case RouteName.StatisticsSubdomains:
    case RouteName.StatisticsSubdomain:
    case RouteName.StatisticsDnsRequests:
      return <StatisticsView route={route} />;

    // Minor informational routes remain clean placeholders
    default:
      return <RoutePlaceholderView route={route} />;
  }
}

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
          <Suspense
            fallback={
              <div className="py-12 text-center text-xs sw-muted">Loading module…</div>
            }
          >
            {renderRoute(activeRoute)}
          </Suspense>
        </main>
      </div>
      <CommandPalette />
      <OnboardingWizard />
    </div>
  );
}

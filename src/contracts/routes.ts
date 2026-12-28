import { RouteName } from './types';

export type SidebarSectionId =
  | 'home'
  | 'protection'
  | 'dns-tunnel'
  | 'apps'
  | 'statistics'
  | 'filtering-log'
  | 'settings';

export interface RouteMeta {
  route: RouteName;
  enumName: string;
  title: string;
  section: SidebarSectionId;
  serviceContract: string;
  description: string;
  showInSidebar?: boolean;
}

export const SIDEBAR_SECTIONS: {
  id: SidebarSectionId;
  labelKey: string;
  defaultLabel: string;
  defaultRoute: RouteName;
}[] = [
  { id: 'home', labelKey: 'nav.home', defaultLabel: 'Home', defaultRoute: RouteName.Home },
  { id: 'protection', labelKey: 'nav.protection', defaultLabel: 'Protection', defaultRoute: RouteName.Protection },
  { id: 'dns-tunnel', labelKey: 'nav.dnsTunnel', defaultLabel: 'DNS & Tunnel', defaultRoute: RouteName.ProtectionDnsProtection },
  { id: 'apps', labelKey: 'nav.apps', defaultLabel: 'Apps', defaultRoute: RouteName.AppsManagement },
  { id: 'statistics', labelKey: 'nav.statistics', defaultLabel: 'Statistics', defaultRoute: RouteName.Statistics },
  { id: 'filtering-log', labelKey: 'nav.filteringLog', defaultLabel: 'Filtering Log', defaultRoute: RouteName.FilteringLog },
  { id: 'settings', labelKey: 'nav.settings', defaultLabel: 'Settings', defaultRoute: RouteName.Settings },
];

export const ROUTE_REGISTRY: RouteMeta[] = [
  // Home / Core
  { route: RouteName.Home, enumName: 'Home', title: 'Home', section: 'home', serviceContract: 'IProtectionService', description: 'Master protection toggle and live system summary.' },
  { route: RouteName.Stories, enumName: 'Stories', title: 'Guides & Tips', section: 'home', serviceContract: 'INotifyShownService', description: 'Onboarding highlights and privacy feature walkthroughs.' },
  { route: RouteName.Updates, enumName: 'Updates', title: 'Updates', section: 'settings', serviceContract: 'IUpdateService', description: 'GitHub Releases updater with SHA-256 verification.' },

  // Protection
  { route: RouteName.Protection, enumName: 'Protection', title: 'Protection Overview', section: 'protection', serviceContract: 'IProtectionService', description: 'Unified status across all filtering and privacy modules.', showInSidebar: true },
  { route: RouteName.ProtectionAdBlocking, enumName: 'ProtectionAdBlocking', title: 'Ad Blocking', section: 'protection', serviceContract: 'IAdblockingSettingsService', description: 'EasyList and community HTTP ad-blocking filters.', showInSidebar: true },
  { route: RouteName.ProtectionLanguageSpecificAdBlocking, enumName: 'ProtectionLanguageSpecificAdBlocking', title: 'Language-Specific Filters', section: 'protection', serviceContract: 'IRegionalFiltersSettingsService', description: 'Regional filter lists matched by locale.' },
  { route: RouteName.ProtectionAdBlockingUserRules, enumName: 'ProtectionAdBlockingUserRules', title: 'User Rules', section: 'protection', serviceContract: 'IUserRuleService', description: 'Custom HTTP blocking and allowlist rules.', showInSidebar: true },
  { route: RouteName.ProtectionAdBlockingUserRulesAddOrEdit, enumName: 'ProtectionAdBlockingUserRulesAddOrEdit', title: 'Edit User Rule', section: 'protection', serviceContract: 'IUserRuleService', description: 'Add or modify an individual HTTP filtering rule.' },
  { route: RouteName.ProtectionAnnoyanceBlocking, enumName: 'ProtectionAnnoyanceBlocking', title: 'Annoyances', section: 'protection', serviceContract: 'IAnnoyancesBlockingSettingsService', description: 'Cookie banners, newsletter popups, and widgets.', showInSidebar: true },
  { route: RouteName.ProtectionTrackingProtection, enumName: 'ProtectionTrackingProtection', title: 'Tracking Protection', section: 'protection', serviceContract: 'ITrackingProtectionSettingsService', description: 'Stealth Mode privacy guards and tracker lists.', showInSidebar: true },
  { route: RouteName.ProtectionTrackingProtectionCustomSettings, enumName: 'ProtectionTrackingProtectionCustomSettings', title: 'Custom Stealth Settings', section: 'protection', serviceContract: 'ITrackingProtectionSettingsService', description: 'Granular control over all AppliedStealthmodeOption flags.' },
  { route: RouteName.ProtectionSelfDestructionFirstPartyCookies, enumName: 'ProtectionSelfDestructionFirstPartyCookies', title: 'First-Party Cookie TTL', section: 'protection', serviceContract: 'ITrackingProtectionSettingsService', description: 'Lifetime limit for first-party cookies.' },
  { route: RouteName.ProtectionSelfDestructionThirdPartyCookies, enumName: 'ProtectionSelfDestructionThirdPartyCookies', title: 'Third-Party Cookie TTL', section: 'protection', serviceContract: 'ITrackingProtectionSettingsService', description: 'Lifetime limit for third-party cookies.' },
  { route: RouteName.ProtectionHideRefererFromThirdParties, enumName: 'ProtectionHideRefererFromThirdParties', title: 'Hide Referer', section: 'protection', serviceContract: 'ITrackingProtectionSettingsService', description: 'Strip or rewrite cross-origin Referer headers.' },
  { route: RouteName.ProtectionHideYourUserAgent, enumName: 'ProtectionHideYourUserAgent', title: 'Mask User-Agent', section: 'protection', serviceContract: 'ITrackingProtectionSettingsService', description: 'Normalize User-Agent and Sec-Ch-Ua* hints.' },
  { route: RouteName.ProtectionMaskYourIpAddress, enumName: 'ProtectionMaskYourIpAddress', title: 'Mask IP Header', section: 'protection', serviceContract: 'ITrackingProtectionSettingsService', description: 'Configure optional X-Forwarded-For value.' },
  { route: RouteName.ProtectionBrowsingSecurity, enumName: 'ProtectionBrowsingSecurity', title: 'Browsing Security', section: 'protection', serviceContract: 'IBrowsingSecuritySettingsService', description: 'Fail-open phishing and malware domain protection.', showInSidebar: true },
  { route: RouteName.ProtectionParentalControl, enumName: 'ProtectionParentalControl', title: 'Parental Control', section: 'protection', serviceContract: 'IParentalControlSettingsService', description: 'SafeSearch (9 engines) and executable download blocking.' },
  { route: RouteName.ProtectionParentalControlAllowlist, enumName: 'ProtectionParentalControlAllowlist', title: 'Parental Allowlist', section: 'protection', serviceContract: 'IParentalControlSettingsService', description: 'Domains exempted from parental filtering.' },
  { route: RouteName.ProtectionParentalControlBlocklist, enumName: 'ProtectionParentalControlBlocklist', title: 'Parental Blocklist', section: 'protection', serviceContract: 'IParentalControlSettingsService', description: 'Explicitly blocked domains under parental control.' },
  { route: RouteName.ProtectionExtensions, enumName: 'ProtectionExtensions', title: 'Extensions & Userscripts', section: 'protection', serviceContract: 'IExtensionsSettingsService', description: 'Manage local userscripts and GM_* SQLite storage.', showInSidebar: true },
  { route: RouteName.ProtectionProtectAgainstDpi, enumName: 'ProtectionProtectAgainstDpi', title: 'Anti-DPI', section: 'protection', serviceContract: 'IAntiDpiService', description: 'TLS ClientHello splitting and HTTP framing controls.', showInSidebar: true },
  { route: RouteName.ProtectionProtectAgainstDpiClientHelloSplit, enumName: 'ProtectionProtectAgainstDpiClientHelloSplit', title: 'ClientHello Split', section: 'protection', serviceContract: 'IAntiDpiService', description: 'Configure AGSP split strategy (0..5) and fragment size.' },
  { route: RouteName.ProtectionProtectAgainstDpiHttpSplit, enumName: 'ProtectionProtectAgainstDpiHttpSplit', title: 'HTTP Split & Padding', section: 'protection', serviceContract: 'IAntiDpiService', description: 'Host space juggling and first-packet cookie padding.' },

  // DNS & WireGuard Tunnel
  { route: RouteName.ProtectionDnsProtection, enumName: 'ProtectionDnsProtection', title: 'DNS Protection', section: 'dns-tunnel', serviceContract: 'IDnsProtectionSettingsService', description: 'Encrypted DNS proxy, cache, and WFP leak firewall.', showInSidebar: true },
  { route: RouteName.ProtectionDnsServer, enumName: 'ProtectionDnsServer', title: 'DNS Server Selection', section: 'dns-tunnel', serviceContract: 'IDnsProtectionSettingsService', description: 'Choose Plain, DoH, DoT, DoQ, DNSCrypt, or sdns:// upstream.', showInSidebar: true },
  { route: RouteName.ProtectionDnsServerDetails, enumName: 'ProtectionDnsServerDetails', title: 'DNS Server Details', section: 'dns-tunnel', serviceContract: 'IDnsProtectionSettingsService', description: 'Inspect protocol flags, bootstrap IPs, and latency.' },
  { route: RouteName.ProtectionEditDnsServer, enumName: 'ProtectionEditDnsServer', title: 'Add / Edit DNS Server', section: 'dns-tunnel', serviceContract: 'IDnsProtectionSettingsService', description: 'Configure a custom encrypted DNS resolver.' },
  { route: RouteName.ProtectionDnsFilters, enumName: 'ProtectionDnsFilters', title: 'DNS Blocklists', section: 'dns-tunnel', serviceContract: 'IFilterService', description: 'OISD, HaGeZi, and StevenBlack DNS lists.', showInSidebar: true },
  { route: RouteName.ProtectionDnsUserRules, enumName: 'ProtectionDnsUserRules', title: 'DNS User Rules', section: 'dns-tunnel', serviceContract: 'IUserRuleService', description: 'Custom DNS rules including $dnsrewrite.' },
  { route: RouteName.ProtectionDnsUserRulesAddOrEdit, enumName: 'ProtectionDnsUserRulesAddOrEdit', title: 'Edit DNS User Rule', section: 'dns-tunnel', serviceContract: 'IUserRuleService', description: 'Create or modify an individual DNS rule.' },
  { route: RouteName.ProtectionDnsAllowlist, enumName: 'ProtectionDnsAllowlist', title: 'DNS Allowlist', section: 'dns-tunnel', serviceContract: 'IDnsProtectionSettingsService', description: 'Domains exempted from DNS blocking.' },
  { route: RouteName.ProtectionDnsBlocklist, enumName: 'ProtectionDnsBlocklist', title: 'DNS Blocklist', section: 'dns-tunnel', serviceContract: 'IDnsProtectionSettingsService', description: 'Explicitly blocked DNS hostnames.' },
  { route: RouteName.ProtectionTunnel, enumName: 'ProtectionTunnel', title: 'WireGuard Tunnel', section: 'dns-tunnel', serviceContract: 'IWireGuardTunnelService', description: 'Optional boringtun WireGuard client sharing Wintun.', showInSidebar: true },

  // Apps
  { route: RouteName.AppsManagement, enumName: 'AppsManagement', title: 'Apps Management', section: 'apps', serviceContract: 'IAppsManagementService', description: 'Per-application filtering, HTTPS, and tunnel routing.', showInSidebar: true },
  { route: RouteName.AppsManagementSeparateApp, enumName: 'AppsManagementSeparateApp', title: 'Application Details', section: 'apps', serviceContract: 'IAppsManagementService', description: 'Inspect rules and exclusions for a single executable.' },

  // Statistics
  { route: RouteName.Statistics, enumName: 'Statistics', title: 'Statistics Overview', section: 'statistics', serviceContract: 'IStatisticsService', description: 'Aggregated request and bandwidth savings metrics.', showInSidebar: true },
  { route: RouteName.StatisticsApps, enumName: 'StatisticsApps', title: 'By Application', section: 'statistics', serviceContract: 'IStatisticsService', description: 'Traffic and blocked counts grouped by app.', showInSidebar: true },
  { route: RouteName.StatisticsApp, enumName: 'StatisticsApp', title: 'Application Statistics', section: 'statistics', serviceContract: 'IStatisticsService', description: 'Detailed request breakdown for one app.' },
  { route: RouteName.StatisticsExecutables, enumName: 'StatisticsExecutables', title: 'By Executable', section: 'statistics', serviceContract: 'IStatisticsService', description: 'Traffic grouped by process binary name.' },
  { route: RouteName.StatisticsExecutable, enumName: 'StatisticsExecutable', title: 'Executable Statistics', section: 'statistics', serviceContract: 'IStatisticsService', description: 'Detailed traffic breakdown for one executable.' },
  { route: RouteName.StatisticsCompanies, enumName: 'StatisticsCompanies', title: 'By Company', section: 'statistics', serviceContract: 'IStatisticsService', description: 'Top advertising and tracking organizations.', showInSidebar: true },
  { route: RouteName.StatisticsCompany, enumName: 'StatisticsCompany', title: 'Company Statistics', section: 'statistics', serviceContract: 'IStatisticsService', description: 'Domains associated with a single tracker company.' },
  { route: RouteName.StatisticsDomains, enumName: 'StatisticsDomains', title: 'By Domain', section: 'statistics', serviceContract: 'IStatisticsService', description: 'Top contacted and blocked root domains.' },
  { route: RouteName.StatisticsDomain, enumName: 'StatisticsDomain', title: 'Domain Statistics', section: 'statistics', serviceContract: 'IStatisticsService', description: 'Requests and subdomains for one root domain.' },
  { route: RouteName.StatisticsSubdomains, enumName: 'StatisticsSubdomains', title: 'By Subdomain', section: 'statistics', serviceContract: 'IStatisticsService', description: 'Per-subdomain request metrics.' },
  { route: RouteName.StatisticsSubdomain, enumName: 'StatisticsSubdomain', title: 'Subdomain Statistics', section: 'statistics', serviceContract: 'IStatisticsService', description: 'Detailed stats for one subdomain.' },
  { route: RouteName.StatisticsDnsRequests, enumName: 'StatisticsDnsRequests', title: 'DNS Statistics', section: 'statistics', serviceContract: 'IStatisticsService', description: 'DNS query volumes, cache hits, and blocked domains.', showInSidebar: true },

  // Filtering Log
  { route: RouteName.FilteringLog, enumName: 'FilteringLog', title: 'Filtering Log', section: 'filtering-log', serviceContract: 'IFilteringLogService', description: 'Real-time 10,000-record ring buffer and 4-tab inspector.', showInSidebar: true },

  // Settings
  { route: RouteName.Settings, enumName: 'Settings', title: 'Settings Overview', section: 'settings', serviceContract: 'IInternalService', description: 'General configuration and system controls.', showInSidebar: true },
  { route: RouteName.SettingsApp, enumName: 'SettingsApp', title: 'Application Settings', section: 'settings', serviceContract: 'IApplicationSettingsService', description: 'Theme, language (38 locales incl. RTL), and startup.', showInSidebar: true },
  { route: RouteName.SettingsNetwork, enumName: 'SettingsNetwork', title: 'Network Settings', section: 'settings', serviceContract: 'INetworkSettingsService', description: 'Interception mode, local proxy port, and outbound proxy.', showInSidebar: true },
  { route: RouteName.SettingsNetworkDriver, enumName: 'SettingsNetworkDriver', title: 'Interception Adapter', section: 'settings', serviceContract: 'INetworkSettingsService', description: 'Switch between signed Wintun TUN and System Proxy fallback.' },
  { route: RouteName.SettingsAppFilterProxy, enumName: 'SettingsAppFilterProxy', title: 'Outbound Proxy', section: 'settings', serviceContract: 'INetworkSettingsService', description: 'Configure HTTP(S), SOCKS4, or SOCKS5 upstream proxy.' },
  { route: RouteName.SettingsHttpsFiltering, enumName: 'SettingsHttpsFiltering', title: 'HTTPS Filtering', section: 'settings', serviceContract: 'IHttpsFilteringService', description: 'Per-install Root CA and TLS inspection settings.', showInSidebar: true },
  { route: RouteName.SettingsWebsiteAllowlist, enumName: 'SettingsWebsiteAllowlist', title: 'Website Allowlist', section: 'settings', serviceContract: 'IHttpsFilteringService', description: 'Domains excluded from HTTPS filtering.' },
  { route: RouteName.SettingsWebsiteEvExclusions, enumName: 'SettingsWebsiteEvExclusions', title: 'EV Exclusions', section: 'settings', serviceContract: 'IHttpsFilteringService', description: 'Extended Validation banking certificate bypass list.' },
  { route: RouteName.SettingsFilterEvCertificate, enumName: 'SettingsFilterEvCertificate', title: 'EV Certificate Policy', section: 'settings', serviceContract: 'IHttpsFilteringService', description: 'Toggle inspection of EV-validated TLS certificates.' },
  { route: RouteName.SettingsWindowsPrivacy, enumName: 'SettingsWindowsPrivacy', title: 'Windows Privacy (8 HKLM)', section: 'settings', serviceContract: 'IWindowsPrivacyService', description: 'Snapshot & restore Windows Telemetry, Ads ID, and Recall.', showInSidebar: true },
  { route: RouteName.SettingsAdvanced, enumName: 'SettingsAdvanced', title: 'Advanced Settings (28)', section: 'settings', serviceContract: 'IAdvancedSettingsService', description: 'All 28 WindowsAdvancedSettings knobs.', showInSidebar: true },
  { route: RouteName.SettingsAdvancedExcludeAppsFromFiltering, enumName: 'SettingsAdvancedExcludeAppsFromFiltering', title: 'Excluded App Paths', section: 'settings', serviceContract: 'IAdvancedSettingsService', description: 'Executable paths bypassed before interception.' },
  { route: RouteName.SettingsAdvancedExcludeIpRangesFromFiltering, enumName: 'SettingsAdvancedExcludeIpRangesFromFiltering', title: 'Excluded IP Ranges', section: 'settings', serviceContract: 'IAdvancedSettingsService', description: 'Private/multicast CIDR ranges skipped by filtering.' },
  { route: RouteName.SettingsAdvancedTcpKeepaliveForOutgoingSockets, enumName: 'SettingsAdvancedTcpKeepaliveForOutgoingSockets', title: 'TCP Keepalive', section: 'settings', serviceContract: 'IAdvancedSettingsService', description: 'Keepalive settings for outgoing proxy sockets.' },
  { route: RouteName.SettingsAdvancedFragmentationDelay, enumName: 'SettingsAdvancedFragmentationDelay', title: 'Fragmentation Delay', section: 'settings', serviceContract: 'IAdvancedSettingsService', description: 'Delay timer between Anti-DPI TLS fragments.' },
  { route: RouteName.SettingsAdvancedUseFallbackDnsServers, enumName: 'SettingsAdvancedUseFallbackDnsServers', title: 'Fallback DNS Servers', section: 'settings', serviceContract: 'IAdvancedSettingsService', description: 'Configure fallback resolvers when primary fails.' },
  { route: RouteName.SettingsAdvancedCustomBootstrapAddresses, enumName: 'SettingsAdvancedCustomBootstrapAddresses', title: 'Custom Bootstrap IPs', section: 'settings', serviceContract: 'IAdvancedSettingsService', description: 'Bootstrap DNS IPs for DoH/DoT upstream resolution.' },
  { route: RouteName.SettingsAdvancedBlockingModeForDnsRules, enumName: 'SettingsAdvancedBlockingModeForDnsRules', title: 'DNS Blocking Mode', section: 'settings', serviceContract: 'IAdvancedSettingsService', description: 'REFUSED, NXDOMAIN, Custom IP, or Unspecified.' },
  { route: RouteName.SettingsAdvancedExcludedWifiNetworks, enumName: 'SettingsAdvancedExcludedWifiNetworks', title: 'Excluded Wi-Fi SSIDs', section: 'settings', serviceContract: 'IAdvancedSettingsService', description: 'Auto-disable DNS filtering on trusted Wi-Fi networks.' },
  { route: RouteName.SettingsAdvancedFilterSecureDns, enumName: 'SettingsAdvancedFilterSecureDns', title: 'Filter Secure DNS', section: 'settings', serviceContract: 'IAdvancedSettingsService', description: 'Intercept browser DoH/DoT bypass attempts.' },
  { route: RouteName.SettingsImport, enumName: 'SettingsImport', title: 'Import & Export', section: 'settings', serviceContract: 'IInternalService', description: 'Backup and restore SchemeVersion 1370 JSON settings.' },
  { route: RouteName.SettingsSupport, enumName: 'SettingsSupport', title: 'Diagnostics', section: 'settings', serviceContract: 'ISupportService', description: 'Local diagnostic tools and log bundle export.' },
  { route: RouteName.SettingsSupportBugReport, enumName: 'SettingsSupportBugReport', title: 'Local Issue Draft', section: 'settings', serviceContract: 'ISupportService', description: 'Generate a scrubbed local GitHub issue summary.' },
  { route: RouteName.SettingsSupportLogs, enumName: 'SettingsSupportLogs', title: 'Service Logs', section: 'settings', serviceContract: 'IInternalService', description: 'Export local diagnostic logs without remote upload.' },
  { route: RouteName.SettingsAbout, enumName: 'SettingsAbout', title: 'About SieveWire', section: 'settings', serviceContract: 'IAppInfoService', description: 'Version, clean-room notice, and open-source licenses.' },
];

export const ROUTE_MAP: Map<RouteName, RouteMeta> = new Map(
  ROUTE_REGISTRY.map((entry) => [entry.route, entry])
);

export function getRouteMeta(route: RouteName): RouteMeta {
  return ROUTE_MAP.get(route) ?? ROUTE_REGISTRY[0];
}

/**
 * Shared clean-room TypeScript DTOs, enums, and settings schemas for SieveWire.
 * Mirrors verified contracts in specs/02, specs/06, and specs/07.
 * Strictly omits licensing, DRM, account login, and telemetry contracts.
 */

export interface OperationResult {
  errorCode: number;
  errorDescription: string;
  hasErrorDescription: boolean;
}

export function okResult(): OperationResult {
  return { errorCode: 0, errorDescription: '', hasErrorDescription: false };
}

export function errorResult(errorCode: number, errorDescription: string): OperationResult {
  return { errorCode, errorDescription, hasErrorDescription: errorDescription.length > 0 };
}

/**
 * In-scope SPA route enum matching specs/07 §7.1 (0..73).
 * Explicitly omits SettingsLicense (17) and any promo/paywall routes.
 */
export enum RouteName {
  Unknown = 0,
  Home = 1,
  Statistics = 2,
  StatisticsApps = 3,
  StatisticsApp = 4,
  StatisticsExecutables = 5,
  StatisticsExecutable = 6,
  StatisticsCompanies = 7,
  StatisticsCompany = 8,
  StatisticsDomains = 9,
  StatisticsDomain = 10,
  StatisticsSubdomains = 11,
  StatisticsSubdomain = 12,
  StatisticsDnsRequests = 13,
  Stories = 14,
  Settings = 15,
  SettingsApp = 16,
  // 17 (SettingsLicense) intentionally excluded
  SettingsSupport = 18,
  SettingsSupportBugReport = 19,
  SettingsAbout = 20,
  SettingsNetwork = 21,
  SettingsAdvanced = 22,
  SettingsAppFilterProxy = 23,
  SettingsHttpsFiltering = 24,
  SettingsWebsiteAllowlist = 25,
  SettingsWebsiteEvExclusions = 26,
  Updates = 27,
  Protection = 28,
  ProtectionAdBlocking = 29,
  ProtectionLanguageSpecificAdBlocking = 30,
  ProtectionAdBlockingUserRules = 31,
  ProtectionAdBlockingUserRulesAddOrEdit = 32,
  ProtectionAnnoyanceBlocking = 33,
  ProtectionBrowsingSecurity = 34,
  ProtectionParentalControl = 35,
  ProtectionParentalControlAllowlist = 36,
  ProtectionParentalControlBlocklist = 37,
  ProtectionExtensions = 38,
  ProtectionTrackingProtection = 39,
  ProtectionDnsProtection = 40,
  ProtectionDnsServer = 41,
  ProtectionDnsFilters = 42,
  ProtectionDnsUserRules = 43,
  ProtectionDnsUserRulesAddOrEdit = 44,
  ProtectionDnsAllowlist = 45,
  ProtectionDnsBlocklist = 46,
  ProtectionTrackingProtectionCustomSettings = 47,
  ProtectionSelfDestructionFirstPartyCookies = 48,
  ProtectionSelfDestructionThirdPartyCookies = 49,
  ProtectionHideRefererFromThirdParties = 50,
  ProtectionHideYourUserAgent = 51,
  ProtectionMaskYourIpAddress = 52,
  ProtectionProtectAgainstDpi = 53,
  ProtectionDnsServerDetails = 54,
  ProtectionEditDnsServer = 55,
  AppsManagement = 56,
  AppsManagementSeparateApp = 57,
  SettingsAdvancedExcludeAppsFromFiltering = 58,
  SettingsAdvancedExcludeIpRangesFromFiltering = 59,
  SettingsAdvancedTcpKeepaliveForOutgoingSockets = 60,
  SettingsAdvancedFragmentationDelay = 61,
  SettingsAdvancedUseFallbackDnsServers = 62,
  SettingsAdvancedCustomBootstrapAddresses = 63,
  SettingsAdvancedBlockingModeForDnsRules = 64,
  SettingsAdvancedExcludedWifiNetworks = 65,
  SettingsAdvancedFilterSecureDns = 66,
  ProtectionTunnel = 67, // WireGuard (boringtun) tunnel slot
  SettingsImport = 68,
  SettingsNetworkDriver = 69,
  SettingsSupportLogs = 70,
  ProtectionProtectAgainstDpiClientHelloSplit = 71,
  ProtectionProtectAgainstDpiHttpSplit = 72,
  SettingsFilterEvCertificate = 73,
  FilteringLog = 74, // IntegratedFilteringLog view inside unified shell
  SettingsWindowsPrivacy = 75, // Dedicated Windows Telemetry & Recall view
}

/** Onboarding wizard enum matching specs/07 §7.1 (0..8). */
export enum WizardRouteName {
  Unknown = 0,
  Home = 1,
  BlockAds = 2,
  BlockAnnoyances = 3,
  BlockPhishingAndMalware = 4,
  BlockTrackers = 5,
  EnableHttpsFiltering = 6,
  BrowserCompanion = 7,
  Finish = 8,
}

export enum ProtectionState {
  Starting = 'Starting',
  Filter = 'Filter',
  Stopping = 'Stopping',
  Stopped = 'Stopped',
  Error = 'Error',
  Restarting = 'Restarting',
}

export type FilteringStatus = ProtectionState;

export type InterceptionMode = 'Wintun' | 'SystemProxy';

export type ThemePreference = 'light' | 'dark' | 'system';

export enum UpdateChannel {
  Release = 0,
  Beta = 1,
  Nightly = 3,
}

export enum UpdateState {
  Idle = 0,
  Checking = 1,
  Available = 2,
  Downloading = 3,
  ReadyToInstall = 4,
  Installing = 5,
  UpToDate = 6,
  Error = 7,
}

export enum Period {
  Day = 0,
  Week = 1,
  TwoWeeks = 2,
  All = 3,
}

export enum DnsBlockingMode {
  Refused = 0,
  NxDomain = 1,
  CustomIp = 2,
  Unspecified = 3,
}

export enum AntiDpiSplitStrategy {
  TcpFixed = 0,
  TlsFixed = 1,
  SniStart = 2,
  SniEnd = 3,
  SniMiddle = 4,
  SniRandom = 5,
}

export enum LogRecordType {
  Blocked = 0,
  Whitelisted = 1,
  Processed = 2,
  ProcessedMeta = 3,
  Failed = 4,
  Bypassed = 5,
}

export enum LogRecordBlockType {
  UrlFilter = 0,
  ParentalControl = 1,
  Safebrowsing = 2,
  StealthMode = 3,
  Cosmetic = 4,
  Replace = 5,
  HtmlElement = 6,
  Csp = 7,
  Cookie = 8,
  Header = 9,
  Permissions = 10,
  JsonPrune = 11,
  XmlPrune = 12,
  Hls = 13,
  RemoveParam = 14,
  ReferrerPolicy = 15,
  Extension = 16,
  UrlTransform = 17,
}

export enum ContentTypeUI {
  None = 0,
  Other = 1,
  HTML = 2,
  CSS = 4,
  Javascript = 8,
  Ajax = 16,
  Image = 32,
  Media = 64,
  Connection = 128,
  HttpsTunnel = 256,
  Cookie = 512,
  DNS = 1024,
  Any = 2047,
}

export enum FilteringLogActionCode {
  Block = 0,
  Unblock = 1,
}

export enum RuleGenerationOptions {
  None = 0,
  AllDomains = 1,
  Important = 2,
  Thirdparty = 4,
  Appname = 8,
  Removeparam = 16,
  DnsType = 32,
}

export enum TrackingSettingsLevel {
  Standard = 0,
  High = 1,
  Custom = 2,
}

export interface AntiDpiConfiguration {
  enabled: boolean;
  clientHelloSplitFragmentSize: number;
  httpSplitFragmentSize: number;
  httpSpaceJuggling: boolean;
  clientHelloSplitStrategy: AntiDpiSplitStrategy;
  fragmentDelayMs: number;
  cookiePaddingEnabled: boolean;
  cookiePaddingChunks: number;
  cookiePaddingChunkSize: number;
  fakeDnsEnabled: boolean;
  downgradeHttp3: boolean;
}

export interface StealthModeSettings {
  enabled: boolean;
  level: TrackingSettingsLevel;
  blockTrackers: boolean;
  removeXClientDataHeader: boolean;
  sendDoNotTrackHeader: boolean;
  blockThirdPartyCookies: boolean;
  blockThirdPartyCookiesMin: number;
  blockFirstPartyCookies: boolean;
  blockFirstPartyCookiesMin: number;
  disableThirdPartyCache: boolean;
  blockWebRtc: boolean;
  blockBrowserPushApi: boolean;
  blockBrowserLocationApi: boolean;
  blockBrowserFlash: boolean;
  blockBrowserJava: boolean;
  stripUrl: boolean;
  hideSearchQueries: boolean;
  removeReferrerFromThirdPartyRequests: boolean;
  hideRefererCustomUrl: string;
  hideUserAgent: boolean;
  customUserAgent: string;
  hideIp: boolean;
  customIp: string;
  blockThirdPartyAuthorization: boolean;
  antiDpiConfiguration: AntiDpiConfiguration;
}

export interface ParentalControlSettings {
  isSafeSearchEnabled: boolean;
  isBlockExecutablesDownloadEnabled: boolean;
  blockAdultWebsites: boolean;
  hasPassword: boolean;
  passwordSaltHash?: string;
}

export interface AnnoyancesSettings {
  enabled: boolean;
  forcedFiltersConsentGranted: boolean;
  blockCookieNotices: boolean;
  blockPopups: boolean;
  blockMobileAppBanners: boolean;
  blockWidgets: boolean;
  blockOtherAnnoyances: boolean;
}

export interface ProtectionSettings {
  isAdBlockerEnabled: boolean;
  isBrowsingSecurityEnabled: boolean;
  isParentalControlEnabled: boolean;
  isExtensionsEnabled: boolean;
  isStealthModeEnabled: boolean;
  isLanguagesFiltersAutoDetectionEnabled: boolean;
  isAbpFiltersDetectionEnabled: boolean;
  isPopupNotificationsEnabled: boolean;
  isSoundNotificationsEnabled: boolean;
  isLanguageSpecificFilteringEnabled: boolean;
  isAnnoyancesBlockingEnabled: boolean;
  basicProtectionEnabled: boolean;
  blockSearchAdsAndSelfPromotion: boolean;
  userRulesEnabled: boolean;
  regionalFilterCodes: string[];
  parentalControlSettings: ParentalControlSettings;
  stealthModeSettings: StealthModeSettings;
  annoyancesSettings: AnnoyancesSettings;
}

export interface DnsServerEntry {
  uid: string;
  name: string;
  protocol: 'System' | 'Plain' | 'DoH' | 'DoT' | 'DoQ' | 'DNSCrypt';
  address: string;
  description: string;
  features: string[];
  isCustom?: boolean;
  latencyMs?: number;
}

export interface DnsSettings {
  isEnabled: boolean;
  dnsFiltersEnabled: boolean;
  selectedDnsServer: DnsServerEntry;
  customDnsServers: DnsServerEntry[];
  adblockBlockingMode: DnsBlockingMode;
  hostsBlockingMode: DnsBlockingMode;
  customBlockingIpv4: string;
  customBlockingIpv6: string;
  optimisticCache: boolean;
  wfpLeakFirewall: boolean;
  stripEch: boolean;
  stripH3Alpn: boolean;
  enableDns64: boolean;
  parallelUpstreamQueries: boolean;
  fallbackDomains: string[];
  bootstrapIps: string[];
  dnsAllowlist: string[];
  dnsBlocklist: string[];
  blockedResponseTtlSec: number;
}

export interface WireGuardSettings {
  enabled: boolean;
  interfaceName: string;
  endpoint: string;
  address: string;
  allowedIps: string;
  dns: string;
  mtu: number;
  persistentKeepalive: number;
  killSwitch: boolean;
  dnsThroughTunnel: boolean;
  excludedCidrs: string[];
  hasPrivateKey: boolean;
  rawConf: string;
  lastHandshakeAt: number | null;
  rxBytes: number;
  txBytes: number;
}

export interface NetworkSettings {
  filteringMode: InterceptionMode;
  isFilterHttpsEnabled: boolean;
  filterEvCertificates: boolean;
  firefoxNssTrust: boolean;
  tls13Enabled: boolean;
  echClientEnabled: boolean;
  http3FilteringEnabled: boolean;
  minimizeToTray: boolean;
  localProxyPort: number;
  outboundProxyType: 'SystemDefault' | 'Direct' | 'Http' | 'Https' | 'Socks4' | 'Socks5' | 'Http2';
  outboundProxyHost: string;
  outboundProxyPort: number;
  outboundProxyUsername: string;
  hasOutboundProxyPassword: boolean;
  httpsExclusions: string[];
  evExclusions: string[];
  rootCaInstalledAt: number;
}

export interface StatisticsSettings {
  statisticsEnabled: boolean;
}

export interface GeneralSettings {
  isAutoUpdateEnabled: boolean;
  filtersUpdatePeriodHours: number;
  debugMode: boolean;
  isRunOnStartup: boolean;
  updateChannel: UpdateChannel;
  locale: string;
  theme: ThemePreference;
}

export interface WizardSettings {
  isWizardNeeded: boolean;
  lastCompletedStep: WizardRouteName;
}

/** Exact 28 WindowsAdvancedSettings knobs matching specs/06 §2.2. */
export interface WindowsAdvancedSettings {
  FilteringExcludePath: string;
  EnablePopupNotifications: boolean;
  AbpFiltersDetectionEnabled: boolean;
  UseRedirectDriver: boolean;
  ShowOnStart: boolean;
  FilterLocalhost: boolean;
  EnableHarWriting: boolean;
  ShowQuic: boolean;
  BlockJava: boolean;
  DnsCustomTimeout: number;
  DnsBlockingMode: DnsBlockingMode;
  FilterSecureDns: boolean;
  DnsCustomIpv4Address: string;
  DnsCustomIpv6Address: string;
  DnsFallbackMode: number;
  DnsCustomBootstraps: string[];
  DnsCustomFallbacks: string[];
  DnsExclusions: string[];
  BlockEch: boolean;
  EnableFiltersUpdateNotifications: boolean;
  FilterOnServiceStart: boolean;
  ExcludeIpRanges: boolean;
  ExcludedIpRangesList: string[];
  WifiExclusionsDns: string[];
  TcpFastOpenBlock: boolean;
  BlockBrowserFlash: boolean;
  DnsUseForExclusions: boolean;
  DnsUseOnTimeout: boolean;
}

export interface WindowsPrivacyKey {
  id: string;
  toggleGroup:
    | 'DisableWindowsTelemetry'
    | 'TurnOffAdvertisingId'
    | 'DisableWindowsDefender'
    | 'DisableWAPPushMessageRoutingService'
    | 'DisableWindowsRecall';
  keyPath: string;
  valueName: string;
  valueType: 'REG_DWORD';
  blockedValue: number;
  nominalValue: number;
  createIfMissing: boolean;
  currentValue: number | null;
  snapshotValue: number | null;
  hasSnapshot: boolean;
  sideEffect?: string;
  blocked: boolean;
}

export interface FilterListInfo {
  id: string;
  name: string;
  category: 'ads' | 'privacy' | 'annoyances' | 'security' | 'dns' | 'regional';
  sourceUrl: string;
  enabled: boolean;
  requiresConsent?: boolean;
  ruleCount: number;
  lastUpdated: number;
  sha256: string;
}

export interface GmStorageEntry {
  key: string;
  val: string;
  updatedAt: number;
}

export interface UserScriptInfo {
  id: string;
  name: string;
  version: string;
  description: string;
  enabled: boolean;
  matches: string[];
  excludes?: string[];
  grants: string[];
  connects?: string[];
  sourceUrl?: string;
  lastUpdated?: number;
  code: string;
  gmValues: GmStorageEntry[];
}

export interface AppInfoEntry {
  uid: string;
  name: string;
  executable: string;
  path: string;
  category: 'Browser' | 'Messaging' | 'Dev Tool' | 'Media' | 'Game';
  filterTraffic: boolean;
  filterHttps: boolean;
  routeThroughTunnel: boolean;
  isUserAdded?: boolean;
  isStoreApp?: boolean;
  note?: string;
}

export interface CommonStatistics {
  period: Period;
  totalRequests: number;
  blockedAds: number;
  blockedTrackers: number;
  blockedDns: number;
  savedBytes: number;
}

export interface StatisticsTimePoint {
  label: string;
  blocked: number;
  allowed: number;
  dnsBlocked: number;
}

export interface StatisticsBreakdownItem {
  id: string;
  name: string;
  subtitle: string;
  category: 'app' | 'executable' | 'company' | 'domain' | 'subdomain' | 'dns';
  totalRequests: number;
  blockedRequests: number;
  savedBytes: number;
  isTracker?: boolean;
  relatedItems?: { label: string; count: number; blocked: number }[];
}

export interface DetailedStatistics {
  period: Period;
  summary: CommonStatistics;
  blockRatioPct: number;
  timeSeries: StatisticsTimePoint[];
  apps: StatisticsBreakdownItem[];
  executables: StatisticsBreakdownItem[];
  companies: StatisticsBreakdownItem[];
  domains: StatisticsBreakdownItem[];
  subdomains: StatisticsBreakdownItem[];
  dnsRequests: StatisticsBreakdownItem[];
}

export interface RuleTemplate {
  templateId: string;
  template: string;
}

export interface GeneratedRuleTemplates {
  templates: RuleTemplate[];
  allowedOptions: number;
  requiredOptions: number;
  suggestedOptions: number;
  code: FilteringLogActionCode;
}

export interface InactiveReason {
  linkText: string;
  route: RouteName;
  message: string;
}

export type PreviewType = 'none' | 'image' | 'text';

/** Normalized 101-property LogRecordUI schema matching specs/07 §2.2. */
export interface FilteringLogRecord {
  // Identity & Timing (9)
  requestArgId: string;
  connectionId: number;
  requestId: number;
  processId: number;
  time: number;
  startProcessRequestTime: number;
  startProcessRequestTimeString: string;
  elapsedMs: number;
  processRequestElapsedString: string;

  // App & Process (4)
  appExecutable: string;
  appPath: string;
  process: string;
  isProxyClientPath: boolean;

  // Request / Response (18)
  url: string;
  name: string;
  host: string;
  source?: string;
  redirectUrl?: string;
  method: string;
  protocolType: string;
  remoteIpAddress?: string;
  statusCode: number;
  statusDescription?: string;
  statusString?: string;
  requestSizeBytes: number;
  responseSizeBytes: number;
  size: string;
  requestHeaders: Record<string, string>;
  requestHeadersString: string;
  responseHeaders: Record<string, string>;
  responseHeadersString: string;

  // Content & Element Preview (5)
  contentType: ContentTypeUI;
  typeName: string;
  contentTypeString: string;
  elementContentOverview?: string;
  elementContent?: string;

  // Extra preview payload helpers for Phase 3 Preview tab
  previewType?: PreviewType;
  previewBody?: string;
  previewImageDimensions?: { width: number; height: number };

  // TLS / Certificate / ECH (12)
  hasTlsInfo: boolean;
  tlsVersion?: string;
  cipher?: string;
  certificateIssuer?: string;
  encryptedClientHelloEnabled: boolean;
  echStateText?: string;
  tooltipCertificateCipherFirst?: string;
  tooltipCertificateCipherSecond?: string;
  tooltipCertificateClientHello?: string;
  tooltipCertificateIssuerFirst?: string;
  tooltipCertificateIssuerSecond?: string;
  tooltipCertificateProtocolVersion?: string;

  // DNS Fields (4)
  dnsAnswer?: string;
  dnsStatus?: string;
  dnsType?: string;
  dnsUpstream?: string;

  // Cookies & Stealth (4)
  originalCookie?: string;
  modifiedCookie?: string;
  appliedStealthModeOptions: number;
  appliedStealthModeOptionsString?: string;

  // Status / Classification Flags (18)
  logRecordType: LogRecordType;
  postAppliedLogRecordType?: LogRecordType | null;
  usePostAppliedLogRecordType: boolean;
  blockType: LogRecordBlockType;
  recordTypeDescription?: string;
  summary?: string;
  isRecordShown: boolean;
  isBlockedOrHtmlRemoved: boolean;
  isConnectionBased: boolean;
  isContentFilterRuleBased: boolean;
  isCookieBased: boolean;
  isCspBased: boolean;
  isDnsBased: boolean;
  isFromCache: boolean;
  isHttpsFilteringEnabled: boolean;
  isOutboundProxyUsed: boolean;
  isReplaceBased: boolean;
  isThirdParty: boolean;

  // Fired Rule Metadata (11)
  rule?: string;
  rules?: string;
  ruleUI?: string;
  ruleItems: string[];
  isRulesAvailable: boolean;
  isFiltersAvailable: boolean;
  firedFilterId?: number;
  firedFilter?: string;
  filterOnly?: string;
  language?: string;
  isUserRule?: boolean;

  // Fired Rule Lists (16)
  firedBadFilterRules: string[];
  firedBasicContentRules: string[];
  firedContentRules: string[];
  firedCookieRules: string[];
  firedCspRules: string[];
  firedExtensionRules: string[];
  firedHlsRules: string[];
  firedJsonPruneRules: string[];
  firedPermissionsRules: string[];
  firedReferrerPolicyRules: string[];
  firedRemoveHeaderRules: string[];
  firedRemoveParamRules: string[];
  firedReplaceRules: string[];
  firedStealthRules: string[];
  firedUrlTransformRules: string[];
  firedXmlPruneRules: string[];
}

export interface UpdateInfo {
  state: UpdateState;
  currentVersion: string;
  availableVersion?: string;
  lastCheckedAt: number;
  releaseNotes?: string;
}

export interface SieveWireSettings {
  schemeVersion: '1370';
  protocolVersion: '2';
  protectionSettings: ProtectionSettings;
  networkSettings: NetworkSettings;
  dnsSettings: DnsSettings;
  wireGuardSettings: WireGuardSettings;
  statisticsSettings: StatisticsSettings;
  generalSettings: GeneralSettings;
  wizardSettings: WizardSettings;
  advancedSettings: WindowsAdvancedSettings;
  windowsPrivacyKeys: WindowsPrivacyKey[];
  filterLists: FilterListInfo[];
  userRulesHttp: string[];
  userRulesDns: string[];
  disabledUserRulesHttp: string[];
  disabledUserRulesDns: string[];
  disabledFilterRules: Record<string, string[]>;
  userscripts: UserScriptInfo[];
  apps: AppInfoEntry[];
  parentalAllowlist: string[];
  parentalBlocklist: string[];
  filterUnknownAppsByDefault: boolean;
}

/** Clean-room in-scope push events mirroring specs/02 §2.2. */
export type ServiceEvent =
  | { type: 'ProtectionStateChanged'; state: ProtectionState }
  | { type: 'DnsSettingsChanged' }
  | { type: 'NetworkSettingsChanged' }
  | { type: 'ProtectionSettingsChanged' }
  | { type: 'AdvancedSettingsChanged' }
  | { type: 'GeneralSettingsChanged' }
  | { type: 'ApplicationsChanged' }
  | { type: 'FiltersChanged' }
  | { type: 'FilterRuleChanged'; scope: 'http' | 'dns' }
  | { type: 'UserscriptsChanged' }
  | { type: 'WindowsPrivacyChanged' }
  | { type: 'WireGuardStateChanged'; enabled: boolean }
  | { type: 'StatisticsUpdated'; stats: CommonStatistics }
  | { type: 'NewFilteringLogRecord'; record: FilteringLogRecord }
  | { type: 'FilteringLogDebugChanged'; active: boolean; developerModeFlags: number }
  | { type: 'SettingsResetToDefault' };

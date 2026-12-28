import { useEffect, useState } from 'react';
import {
  ArrowRight,
  Download,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Sparkles,
  Upload,
} from 'lucide-react';
import {
  DnsBlockingMode,
  NetworkSettings,
  RouteName,
  ThemePreference,
  UpdateChannel,
  UpdateInfo,
  UpdateState,
  WindowsAdvancedSettings,
  WindowsPrivacyKey,
  sieveWireBridge,
} from '../../contracts';
import { SUPPORTED_LOCALES } from '../../i18n/locales';
import { useAppStore } from '../../store/useAppStore';
import {
  ConfirmDialog,
  DomainListEditor,
  InlineBanner,
  PageHeader,
  SectionCard,
  SettingRow,
  Switch,
} from '../shared/Controls';

const PRIVACY_GROUPS: {
  group: WindowsPrivacyKey['toggleGroup'];
  title: string;
  desc: string;
  warning?: string;
}[] = [
  {
    group: 'DisableWindowsTelemetry',
    title: 'Disable Windows Telemetry',
    desc: 'Sets AllowTelemetry (2 policy keys) to 0 and disables the DiagTrack service (Start = 4).',
  },
  {
    group: 'TurnOffAdvertisingId',
    title: 'Turn off Windows Advertising ID',
    desc: 'Writes DisabledByGroupPolicy = 1 under Policies\\Microsoft\\Windows\\AdvertisingInfo.',
  },
  {
    group: 'DisableWindowsDefender',
    title: 'Disable Defender Sample Submission',
    desc: 'Sets Spynet SubmitSamplesConsent = 2 (Never send samples).',
    warning: 'Cloud protection warning: disables automatic submission of suspicious files to Microsoft Defender cloud analysis.',
  },
  {
    group: 'DisableWAPPushMessageRoutingService',
    title: 'Disable WAP Push Message Routing Service',
    desc: 'Disables dmwappushservice (and legacy dmwappushsvc if present) and truncates AutoLogger .etl traces.',
  },
  {
    group: 'DisableWindowsRecall',
    title: 'Disable Windows Recall',
    desc: 'Sets Policies\\Microsoft\\Windows\\WindowsAI AllowRecallEnablement = 0.',
  },
];

const UPDATE_STATE_LABELS: Record<UpdateState, string> = {
  [UpdateState.Idle]: 'Idle (0)',
  [UpdateState.Checking]: 'Checking (1)',
  [UpdateState.Available]: 'Update Available (2)',
  [UpdateState.Downloading]: 'Downloading (3)',
  [UpdateState.ReadyToInstall]: 'Ready to Install (4)',
  [UpdateState.Installing]: 'Installing (5)',
  [UpdateState.UpToDate]: 'Up to Date (6)',
  [UpdateState.Error]: 'Error (7)',
};

const ADVANCED_GROUPS: {
  title: string;
  desc: string;
  keys: {
    key: keyof WindowsAdvancedSettings;
    label: string;
    desc: string;
    type: 'bool' | 'number' | 'string' | 'list' | 'blocking';
  }[];
}[] = [
  {
    title: 'Core Filtering & Drivers',
    desc: 'Startup, driver fallback, and loopback controls.',
    keys: [
      { key: 'FilterOnServiceStart', label: 'FilterOnServiceStart', desc: 'Begin filtering before UI launches.', type: 'bool' },
      { key: 'UseRedirectDriver', label: 'UseRedirectDriver', desc: 'Prefer WFP redirect mode when available.', type: 'bool' },
      { key: 'FilterLocalhost', label: 'FilterLocalhost', desc: 'Intercept loopback 127.0.0.1/::1 traffic.', type: 'bool' },
      { key: 'AbpFiltersDetectionEnabled', label: 'AbpFiltersDetectionEnabled', desc: 'Detect abp:subscribe links in browsers.', type: 'bool' },
      { key: 'FilteringExcludePath', label: 'FilteringExcludePath', desc: 'Semicolon-separated executable bypass paths.', type: 'string' },
      { key: 'ExcludeIpRanges', label: 'ExcludeIpRanges', desc: 'Bypass filtering for CIDR ranges listed below.', type: 'bool' },
      { key: 'ExcludedIpRangesList', label: 'ExcludedIpRangesList', desc: 'Comma-separated private/multicast CIDRs.', type: 'list' },
    ],
  },
  {
    title: 'DNS Engine Internals',
    desc: 'Timeouts, fallback modes, ECH, and bootstrap resolution.',
    keys: [
      { key: 'DnsCustomTimeout', label: 'DnsCustomTimeout (ms)', desc: 'Upstream query timeout in milliseconds.', type: 'number' },
      { key: 'DnsBlockingMode', label: 'DnsBlockingMode', desc: 'Global fallback DNS blocking mode.', type: 'blocking' },
      { key: 'FilterSecureDns', label: 'FilterSecureDns', desc: 'Intercept browser DoH/DoT bypass attempts.', type: 'bool' },
      { key: 'DnsCustomIpv4Address', label: 'DnsCustomIpv4Address', desc: 'Override IPv4 answer for Custom IP mode.', type: 'string' },
      { key: 'DnsCustomIpv6Address', label: 'DnsCustomIpv6Address', desc: 'Override IPv6 answer for Custom IP mode.', type: 'string' },
      { key: 'DnsFallbackMode', label: 'DnsFallbackMode', desc: '0 = None, 1 = System, 2 = Custom.', type: 'number' },
      { key: 'DnsCustomBootstraps', label: 'DnsCustomBootstraps', desc: 'Comma-separated bootstrap DNS IPs.', type: 'list' },
      { key: 'DnsCustomFallbacks', label: 'DnsCustomFallbacks', desc: 'Comma-separated fallback resolvers.', type: 'list' },
      { key: 'DnsExclusions', label: 'DnsExclusions', desc: 'Comma-separated DNS bypass domains.', type: 'list' },
      { key: 'WifiExclusionsDns', label: 'WifiExclusionsDns', desc: 'Comma-separated trusted Wi-Fi SSIDs.', type: 'list' },
      { key: 'DnsUseForExclusions', label: 'DnsUseForExclusions', desc: 'Apply DNS rules to excluded apps.', type: 'bool' },
      { key: 'DnsUseOnTimeout', label: 'DnsUseOnTimeout', desc: 'Use fallback server when primary times out.', type: 'bool' },
    ],
  },
  {
    title: 'Protocol & Diagnostics',
    desc: 'QUIC, ECH, TCP Fast Open, legacy plugins, and HAR capture.',
    keys: [
      { key: 'ShowQuic', label: 'ShowQuic', desc: 'Expose QUIC/HTTP3 flows in Filtering Log.', type: 'bool' },
      { key: 'BlockEch', label: 'BlockEch', desc: 'Strip TLS Encrypted ClientHello hints.', type: 'bool' },
      { key: 'TcpFastOpenBlock', label: 'TcpFastOpenBlock', desc: 'Disable TCP Fast Open on filtered sockets.', type: 'bool' },
      { key: 'BlockBrowserFlash', label: 'BlockBrowserFlash', desc: 'Global legacy Flash blocking flag.', type: 'bool' },
      { key: 'BlockJava', label: 'BlockJava', desc: 'Global legacy Java blocking flag.', type: 'bool' },
      { key: 'EnableHarWriting', label: 'EnableHarWriting', desc: 'Write local HAR diagnostic dumps.', type: 'bool' },
      { key: 'ShowOnStart', label: 'ShowOnStart', desc: 'Open main window automatically at login.', type: 'bool' },
      { key: 'EnablePopupNotifications', label: 'EnablePopupNotifications', desc: 'Allow desktop toast notifications.', type: 'bool' },
      { key: 'EnableFiltersUpdateNotifications', label: 'EnableFiltersUpdateNotifications', desc: 'Notify after scheduled filter updates.', type: 'bool' },
    ],
  },
];

export function SettingsSuiteView({ route }: { route: RouteName }) {
  const settings = useAppStore((s) => s.settings);
  const navigate = useAppStore((s) => s.navigate);
  const setTheme = useAppStore((s) => s.setTheme);
  const setLocale = useAppStore((s) => s.setLocale);
  const setInterceptionMode = useAppStore((s) => s.setInterceptionMode);
  const setWizardOpen = useAppStore((s) => s.setWizardOpen);

  const [banner, setBanner] = useState<{ tone: 'error' | 'success' | 'info' | 'warning'; msg: string } | null>(null);
  const [resetConfirmOpen, setResetConfirmOpen] = useState(false);
  const [resetAdvOpen, setResetAdvOpen] = useState(false);
  const [updateInfo, setUpdateInfo] = useState<UpdateInfo | null>(null);
  const [proxyPassDraft, setProxyPassDraft] = useState('');
  const [importText, setImportText] = useState('');

  useEffect(() => {
    if (route === RouteName.Updates) {
      void sieveWireBridge.updates.getUpdateInfo().then(setUpdateInfo);
    }
  }, [route]);

  if (!settings) return null;

  const gs = settings.generalSettings;
  const ns = settings.networkSettings;
  const adv = settings.advancedSettings;

  const showResult = (res: { errorCode: number; errorDescription: string }, okMsg?: string) => {
    if (res.errorCode !== 0) setBanner({ tone: 'error', msg: res.errorDescription });
    else if (okMsg) setBanner({ tone: 'success', msg: okMsg });
  };

  // --- SETTINGS OVERVIEW ---
  if (route === RouteName.Settings) {
    const items = [
      { title: 'Application Settings', desc: 'Startup, tray WebView2 teardown, theme, 38 locales (RTL), backup & reset.', route: RouteName.SettingsApp },
      { title: 'Network & Proxy', desc: 'Interception mode (Wintun / System Proxy), local port, outbound proxy.', route: RouteName.SettingsNetwork },
      { title: 'HTTPS Filtering & Root CA', desc: 'Per-install Root CA, Firefox NSS trust, TLS 1.3, ECH, HTTP/3, exclusions.', route: RouteName.SettingsHttpsFiltering },
      { title: 'Windows Privacy (8 HKLM)', desc: 'Telemetry, Advertising ID, Defender samples, WAP Push, and Recall.', route: RouteName.SettingsWindowsPrivacy },
      { title: 'Advanced Settings (28)', desc: 'All 28 WindowsAdvancedSettings knobs grouped with defaults.', route: RouteName.SettingsAdvanced },
      { title: 'Updates', desc: 'Release / Beta / Nightly channels and UpdateState (0..7) mock.', route: RouteName.Updates },
      { title: 'Import & Export', desc: 'Backup or restore SchemeVersion 1370 JSON configuration.', route: RouteName.SettingsImport },
      { title: 'About SieveWire', desc: 'Version, clean-room pledge, zero telemetry statement, OSS licenses.', route: RouteName.SettingsAbout },
    ];
    return (
      <div className="space-y-5">
        <PageHeader title="Settings" subtitle="Configure application behavior, TLS inspection, Windows privacy policies, and advanced knobs." />
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
          {items.map((item) => (
            <button
              key={item.title}
              type="button"
              onClick={() => navigate(item.route)}
              className="text-start rounded-xl border border-[var(--sw-border)] bg-[var(--sw-surface)] p-4 hover:border-[var(--sw-accent)] transition-colors cursor-pointer"
            >
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-sm font-semibold text-[var(--sw-ink)]">{item.title}</h3>
                <ArrowRight className="w-4 h-4 text-[var(--sw-ink-muted)]" />
              </div>
              <p className="text-xs text-[var(--sw-ink-muted)] mt-1 leading-relaxed">{item.desc}</p>
            </button>
          ))}
        </div>
      </div>
    );
  }

  // --- WINDOWS PRIVACY (5 TOGGLES / 8 HKLM KEYS) ---
  if (route === RouteName.SettingsWindowsPrivacy) {
    return (
      <div className="space-y-5">
        <PageHeader
          title="Windows Privacy Blocker"
          subtitle="All 5 policy toggles covering 8 exact HKLM registry keys with automatic baseline snapshot & restore."
        />

        {banner && <InlineBanner tone={banner.tone} message={banner.msg} onDismiss={() => setBanner(null)} />}

        <InlineBanner
          tone="info"
          message="Before modifying any registry value, SieveWire snapshots the existing OS value (or marks it absent) so turning a toggle off restores your exact baseline."
        />

        <div className="space-y-4">
          {PRIVACY_GROUPS.map((g) => {
            const keys = settings.windowsPrivacyKeys.filter((k) => k.toggleGroup === g.group);
            const allBlocked = keys.filter((k) => k.createIfMissing || k.currentValue !== null || k.hasSnapshot).every((k) => k.blocked);
            const hasSnapshot = keys.some((k) => k.hasSnapshot);

            return (
              <SectionCard
                key={g.group}
                title={g.title}
                description={g.desc}
                actions={
                  <div className="flex items-center gap-3">
                    <span className="text-[11px] font-mono text-[var(--sw-ink-muted)]">
                      {hasSnapshot ? 'Baseline saved' : 'Default OS state'}
                    </span>
                    <Switch
                      checked={allBlocked}
                      label={g.title}
                      onChange={(next) =>
                        void sieveWireBridge.windowsPrivacy.togglePolicyGroup(g.group, next).then((res) =>
                          showResult(res, next ? `${g.title} applied (snapshot saved).` : `${g.title} restored to baseline.`)
                        )
                      }
                    />
                  </div>
                }
              >
                {g.warning && (
                  <div className="mb-3">
                    <InlineBanner tone="warning" message={g.warning} />
                  </div>
                )}
                <div className="overflow-x-auto">
                  <table className="w-full text-[11px] font-mono border-collapse min-w-[600px]">
                    <thead>
                      <tr className="text-[var(--sw-ink-muted)] border-b border-[var(--sw-border-subtle)]">
                        <th className="py-1.5 text-start font-medium">HKLM Path & Value</th>
                        <th className="py-1.5 px-2 text-center font-medium">Baseline</th>
                        <th className="py-1.5 px-2 text-center font-medium">Current</th>
                        <th className="py-1.5 px-2 text-center font-medium">Blocked Target</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--sw-border-subtle)]">
                      {keys.map((k) => (
                        <tr key={k.id}>
                          <td className="py-2 pe-2 text-[var(--sw-ink)]">
                            <div className="break-all">{k.keyPath}</div>
                            <div className="text-[var(--sw-ink-muted)]">
                              {k.valueName} ({k.valueType}){k.sideEffect ? ` · ${k.sideEffect}` : ''}
                            </div>
                          </td>
                          <td className="py-2 px-2 text-center tabular-nums text-[var(--sw-ink-muted)]">
                            {k.hasSnapshot ? (k.snapshotValue ?? 'absent') : '—'}
                          </td>
                          <td className="py-2 px-2 text-center tabular-nums font-semibold text-[var(--sw-ink)]">
                            {k.currentValue ?? 'absent'}
                          </td>
                          <td className="py-2 px-2 text-center tabular-nums text-[var(--sw-ink-muted)]">
                            {k.blockedValue}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </SectionCard>
            );
          })}
        </div>
      </div>
    );
  }

  // --- ADVANCED SETTINGS (ALL 28 KNOBS) ---
  if (
    route === RouteName.SettingsAdvanced ||
    route === RouteName.SettingsAdvancedExcludeAppsFromFiltering ||
    route === RouteName.SettingsAdvancedExcludeIpRangesFromFiltering ||
    route === RouteName.SettingsAdvancedTcpKeepaliveForOutgoingSockets ||
    route === RouteName.SettingsAdvancedFragmentationDelay ||
    route === RouteName.SettingsAdvancedUseFallbackDnsServers ||
    route === RouteName.SettingsAdvancedCustomBootstrapAddresses ||
    route === RouteName.SettingsAdvancedBlockingModeForDnsRules ||
    route === RouteName.SettingsAdvancedExcludedWifiNetworks ||
    route === RouteName.SettingsAdvancedFilterSecureDns
  ) {
    const saveAdv = async (patch: Partial<WindowsAdvancedSettings>) => {
      const res = await sieveWireBridge.settings.setAdvancedSettings(patch);
      showResult(res);
    };

    return (
      <div className="space-y-5">
        <PageHeader
          title="Advanced Settings"
          subtitle="All 28 WindowsAdvancedSettings knobs mapped directly to SchemeVersion 1370."
          actions={
            <button
              type="button"
              onClick={() => setResetAdvOpen(true)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] cursor-pointer"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              Reset 28 Knobs
            </button>
          }
        />

        {banner && <InlineBanner tone={banner.tone} message={banner.msg} onDismiss={() => setBanner(null)} />}

        {ADVANCED_GROUPS.map((grp) => (
          <SectionCard key={grp.title} title={grp.title} description={grp.desc}>
            {grp.keys.map((item) => {
              const val = adv[item.key];
              return (
                <SettingRow
                  key={item.key}
                  title={item.label}
                  description={item.desc}
                  control={
                    item.type === 'bool' ? (
                      <Switch
                        checked={Boolean(val)}
                        label={item.label}
                        onChange={(v) => void saveAdv({ [item.key]: v })}
                      />
                    ) : item.type === 'number' ? (
                      <input
                        type="number"
                        value={Number(val)}
                        onChange={(e) => void saveAdv({ [item.key]: Number(e.target.value) })}
                        className="w-28 px-2.5 py-1 rounded-lg text-xs font-mono border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
                      />
                    ) : item.type === 'blocking' ? (
                      <select
                        value={Number(val)}
                        onChange={(e) =>
                          void saveAdv({ [item.key]: Number(e.target.value) as DnsBlockingMode })
                        }
                        className="px-2.5 py-1 rounded-lg text-xs border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
                      >
                        <option value={DnsBlockingMode.Refused}>REFUSED</option>
                        <option value={DnsBlockingMode.NxDomain}>NXDOMAIN</option>
                        <option value={DnsBlockingMode.CustomIp}>Custom IP</option>
                        <option value={DnsBlockingMode.Unspecified}>0.0.0.0</option>
                      </select>
                    ) : item.type === 'list' ? (
                      <input
                        type="text"
                        defaultValue={(val as string[]).join(', ')}
                        onBlur={(e) => {
                          const list = e.target.value
                            .split(',')
                            .map((s) => s.trim())
                            .filter(Boolean);
                          void saveAdv({ [item.key]: list });
                        }}
                        placeholder="comma-separated"
                        className="w-56 px-2.5 py-1 rounded-lg text-xs font-mono border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
                      />
                    ) : (
                      <input
                        type="text"
                        defaultValue={String(val)}
                        onBlur={(e) => void saveAdv({ [item.key]: e.target.value })}
                        placeholder="blank"
                        className="w-56 px-2.5 py-1 rounded-lg text-xs font-mono border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
                      />
                    )
                  }
                />
              );
            })}
          </SectionCard>
        ))}

        <ConfirmDialog
          open={resetAdvOpen}
          title="Reset all 28 Advanced Settings?"
          description="Restores every WindowsAdvancedSettings knob to its clean-room default."
          confirmLabel="Reset"
          destructive
          onCancel={() => setResetAdvOpen(false)}
          onConfirm={() => {
            setResetAdvOpen(false);
            void sieveWireBridge.settings.resetAdvancedSettings().then(() =>
              setBanner({ tone: 'success', msg: 'All 28 advanced knobs reset to defaults.' })
            );
          }}
        />
      </div>
    );
  }

  // --- WEBSITE ALLOWLIST & EV EXCLUSIONS ---
  if (route === RouteName.SettingsWebsiteAllowlist) {
    return (
      <div className="space-y-5">
        <PageHeader
          title="Website Allowlist (HTTPS Exclusions)"
          subtitle="Domains bypassed from local TLS interception."
          actions={
            <button
              type="button"
              onClick={() => navigate(RouteName.SettingsHttpsFiltering)}
              className="px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] cursor-pointer"
            >
              Back to HTTPS Filtering
            </button>
          }
        />
        <DomainListEditor
          title="HTTPS Exclusions"
          description="Connections to these hostnames are passed through unmodified without MITM certificates."
          placeholder="login.microsoftonline.com"
          domains={ns.httpsExclusions}
          exportFilename="sievewire-https-exclusions.txt"
          onSave={async (next) => {
            const res = await sieveWireBridge.network.setHttpsExclusions(next);
            showResult(res);
          }}
        />
      </div>
    );
  }

  if (route === RouteName.SettingsWebsiteEvExclusions) {
    return (
      <div className="space-y-5">
        <PageHeader
          title="EV Certificate Exclusions"
          subtitle="Financial or high-trust Extended Validation domains excluded from TLS inspection."
          actions={
            <button
              type="button"
              onClick={() => navigate(RouteName.SettingsHttpsFiltering)}
              className="px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] cursor-pointer"
            >
              Back to HTTPS Filtering
            </button>
          }
        />
        <DomainListEditor
          title="EV Exclusions"
          description="Add banking or government domains that must always keep their original EV certificate chain."
          placeholder="bank.example.com"
          domains={ns.evExclusions}
          exportFilename="sievewire-ev-exclusions.txt"
          onSave={async (next) => {
            const res = await sieveWireBridge.network.setEvExclusions(next);
            showResult(res);
          }}
        />
      </div>
    );
  }

  // --- HTTPS FILTERING ---
  if (route === RouteName.SettingsHttpsFiltering || route === RouteName.SettingsFilterEvCertificate) {
    return (
      <div className="space-y-5">
        <PageHeader
          title="HTTPS Filtering"
          subtitle="Local per-install Root CA, TLS 1.3, ECH, HTTP/3 downgrade policy, and certificate exclusions."
          actions={
            <button
              type="button"
              onClick={() =>
                void sieveWireBridge.network.reinstallCertificate().then((res) =>
                  showResult(res, 'Local per-install Root CA regenerated and trusted (simulated).')
                )
              }
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] cursor-pointer"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              Reinstall CA
            </button>
          }
        />

        {banner && <InlineBanner tone={banner.tone} message={banner.msg} onDismiss={() => setBanner(null)} />}

        <SectionCard title="Root CA Status">
          <div className="flex items-center justify-between gap-4 flex-wrap text-xs">
            <div className="flex items-center gap-2 text-emerald-700 dark:text-emerald-400">
              <ShieldCheck className="w-4 h-4" />
              <span className="font-medium">Per-install Root CA trusted in Windows Root Store</span>
            </div>
            <span className="text-[var(--sw-ink-muted)] tabular-nums">
              Installed {new Date(ns.rootCaInstalledAt).toLocaleDateString()}
            </span>
          </div>
        </SectionCard>

        <SectionCard title="TLS Inspection Policy">
          <SettingRow
            title="Enable HTTPS filtering"
            description="Allows ad, tracker, and cosmetic filtering on encrypted HTTPS traffic."
            control={
              <Switch
                checked={ns.isFilterHttpsEnabled}
                onChange={(v) => void sieveWireBridge.network.setSettings({ isFilterHttpsEnabled: v })}
              />
            }
          />
          <SettingRow
            title="Trust CA in Firefox NSS store"
            description="Writes Root CA trust directly into detected Firefox cert9.db profiles."
            control={
              <Switch
                checked={ns.firefoxNssTrust}
                onChange={(v) => void sieveWireBridge.network.setSettings({ firefoxNssTrust: v })}
              />
            }
          />
          <SettingRow
            title="TLS 1.3 support"
            description="Negotiates TLS 1.3 on upstream and local loopback sockets."
            control={
              <Switch
                checked={ns.tls13Enabled}
                onChange={(v) => void sieveWireBridge.network.setSettings({ tls13Enabled: v })}
              />
            }
          />
          <SettingRow
            title="ECH client support"
            description="Supports Encrypted ClientHello where upstream resolvers advertise SVCB/HTTPS records."
            control={
              <Switch
                checked={ns.echClientEnabled}
                onChange={(v) => void sieveWireBridge.network.setSettings({ echClientEnabled: v })}
              />
            }
          />
          <SettingRow
            title="HTTP/3 filtering"
            description="Off by default: browsers gracefully fall back to HTTP/2 over TCP for reliable filtering."
            control={
              <Switch
                checked={ns.http3FilteringEnabled}
                onChange={(v) => void sieveWireBridge.network.setSettings({ http3FilteringEnabled: v })}
              />
            }
          />
          <SettingRow
            title="Filter EV certificates"
            description="When disabled (recommended), banking/EV domains bypass TLS inspection automatically."
            control={
              <Switch
                checked={ns.filterEvCertificates}
                onChange={(v) => void sieveWireBridge.network.setSettings({ filterEvCertificates: v })}
              />
            }
          />
        </SectionCard>

        <SectionCard title="Exclusions">
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => navigate(RouteName.SettingsWebsiteAllowlist)}
              className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] cursor-pointer"
            >
              Website Allowlist ({ns.httpsExclusions.length})
              <ArrowRight className="w-3 h-3" />
            </button>
            <button
              type="button"
              onClick={() => navigate(RouteName.SettingsWebsiteEvExclusions)}
              className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] cursor-pointer"
            >
              EV Exclusions ({ns.evExclusions.length})
              <ArrowRight className="w-3 h-3" />
            </button>
          </div>
        </SectionCard>
      </div>
    );
  }

  // --- NETWORK, DRIVER & OUTBOUND PROXY ---
  if (
    route === RouteName.SettingsNetwork ||
    route === RouteName.SettingsNetworkDriver ||
    route === RouteName.SettingsAppFilterProxy
  ) {
    const saveNet = async (patch: Partial<NetworkSettings>, msg?: string) => {
      const res = await sieveWireBridge.network.setSettings(patch);
      showResult(res, msg);
    };
    const needsProxyHost =
      ns.outboundProxyType !== 'SystemDefault' && ns.outboundProxyType !== 'Direct';

    return (
      <div className="space-y-5">
        <PageHeader
          title="Network & Outbound Proxy"
          subtitle="Choose interception adapter (Wintun TUN or System Proxy fallback) and upstream proxy routing."
        />

        {banner && <InlineBanner tone={banner.tone} message={banner.msg} onDismiss={() => setBanner(null)} />}

        <SectionCard title="Interception Mode" description="Single signed Wintun adapter shared with optional WireGuard tunnel.">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            {[
              {
                mode: 'Wintun' as const,
                title: 'Wintun TUN (Default)',
                desc: 'System-wide packet interception using WireGuard NT signed wintun.dll.',
              },
              {
                mode: 'SystemProxy' as const,
                title: 'System Proxy Fallback',
                desc: 'Zero-driver HTTP/HTTPS proxy fallback for locked-down environments.',
              },
            ].map((m) => (
              <button
                key={m.mode}
                type="button"
                onClick={() => void setInterceptionMode(m.mode)}
                className={`text-start p-3.5 rounded-lg border transition-colors cursor-pointer ${
                  ns.filteringMode === m.mode
                    ? 'border-[var(--sw-accent)] bg-[var(--sw-accent)]/8'
                    : 'border-[var(--sw-border)] bg-[var(--sw-canvas)]'
                }`}
              >
                <div className="text-sm font-semibold text-[var(--sw-ink)]">{m.title}</div>
                <div className="text-xs text-[var(--sw-ink-muted)] mt-1">{m.desc}</div>
              </button>
            ))}
          </div>
          <div className="mt-4 pt-3 border-t border-[var(--sw-border-subtle)] flex items-center justify-between gap-3">
            <div>
              <div className="text-xs font-medium text-[var(--sw-ink)]">Local Proxy Port</div>
              <div className="text-[11px] text-[var(--sw-ink-muted)]">Default 49037 (range 1024–65535)</div>
            </div>
            <input
              type="number"
              defaultValue={ns.localProxyPort}
              onBlur={(e) => void saveNet({ localProxyPort: Number(e.target.value) }, 'Local proxy port saved.')}
              className="w-28 px-2.5 py-1 rounded-lg text-xs font-mono border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
            />
          </div>
        </SectionCard>

        <SectionCard title="Outbound Proxy" description="Chain SieveWire upstream traffic through an external proxy server.">
          <div className="space-y-3 max-w-xl">
            <div>
              <label className="block text-xs font-medium text-[var(--sw-ink)] mb-1">Proxy Protocol</label>
              <select
                value={ns.outboundProxyType}
                onChange={(e) =>
                  void saveNet({
                    outboundProxyType: e.target.value as NetworkSettings['outboundProxyType'],
                  })
                }
                className="w-full px-3 py-1.5 rounded-lg text-sm border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
              >
                <option value="SystemDefault">System Default</option>
                <option value="Direct">Direct (No Proxy)</option>
                <option value="Http">HTTP CONNECT</option>
                <option value="Https">HTTPS CONNECT</option>
                <option value="Socks4">SOCKS4</option>
                <option value="Socks5">SOCKS5 (+UDP)</option>
                <option value="Http2">HTTP/2 CONNECT</option>
              </select>
            </div>

            {needsProxyHost && (
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                <div className="sm:col-span-2">
                  <label className="block text-xs font-medium text-[var(--sw-ink)] mb-1">Host / IP</label>
                  <input
                    type="text"
                    defaultValue={ns.outboundProxyHost}
                    onBlur={(e) => void saveNet({ outboundProxyHost: e.target.value.trim() })}
                    placeholder="127.0.0.1"
                    className="w-full px-3 py-1.5 rounded-lg text-sm font-mono border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-[var(--sw-ink)] mb-1">Port</label>
                  <input
                    type="number"
                    defaultValue={ns.outboundProxyPort}
                    onBlur={(e) => void saveNet({ outboundProxyPort: Number(e.target.value) })}
                    className="w-full px-3 py-1.5 rounded-lg text-sm font-mono border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
                  />
                </div>
                <div className="sm:col-span-2">
                  <label className="block text-xs font-medium text-[var(--sw-ink)] mb-1">Username (optional)</label>
                  <input
                    type="text"
                    defaultValue={ns.outboundProxyUsername}
                    onBlur={(e) => void saveNet({ outboundProxyUsername: e.target.value })}
                    className="w-full px-3 py-1.5 rounded-lg text-sm border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-[var(--sw-ink)] mb-1">Password</label>
                  <input
                    type="password"
                    value={proxyPassDraft}
                    onChange={(e) => setProxyPassDraft(e.target.value)}
                    onBlur={() => {
                      if (proxyPassDraft) {
                        void saveNet({ hasOutboundProxyPassword: true }, 'Proxy credential saved (masked).');
                        setProxyPassDraft('');
                      }
                    }}
                    placeholder={ns.hasOutboundProxyPassword ? '••••••' : 'Optional'}
                    className="w-full px-3 py-1.5 rounded-lg text-sm border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
                  />
                </div>
              </div>
            )}
          </div>
        </SectionCard>
      </div>
    );
  }

  // --- UPDATES ---
  if (route === RouteName.Updates) {
    return (
      <div className="space-y-5">
        <PageHeader
          title="Updates"
          subtitle="GitHub Releases updater with SHA-256 verification and zero telemetry."
          actions={
            <button
              type="button"
              onClick={() =>
                void sieveWireBridge.updates.checkForUpdates().then((info) => {
                  setUpdateInfo(info);
                  setBanner({ tone: 'success', msg: 'Checked latest GitHub Release signature.' });
                })
              }
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-[var(--sw-accent)] text-white cursor-pointer"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              Check Now
            </button>
          }
        />

        {banner && <InlineBanner tone={banner.tone} message={banner.msg} onDismiss={() => setBanner(null)} />}

        <SectionCard title="Update Status">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 text-xs">
            <div>
              <div className="text-[var(--sw-ink-muted)]">Installed Version</div>
              <div className="font-mono text-base font-semibold text-[var(--sw-ink)] mt-0.5 tabular-nums">
                {updateInfo?.currentVersion ?? '0.2.0'}
              </div>
            </div>
            <div>
              <div className="text-[var(--sw-ink-muted)]">State Machine</div>
              <div className="font-semibold text-base text-[var(--sw-ink)] mt-0.5">
                {updateInfo ? UPDATE_STATE_LABELS[updateInfo.state] : 'Up to Date (6)'}
              </div>
            </div>
            <div>
              <div className="text-[var(--sw-ink-muted)]">Release Channel</div>
              <select
                value={gs.updateChannel}
                onChange={(e) =>
                  void sieveWireBridge.updates.setChannel(Number(e.target.value) as UpdateChannel)
                }
                className="mt-0.5 px-2.5 py-1 rounded-lg text-xs border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
              >
                <option value={UpdateChannel.Release}>Release (Stable)</option>
                <option value={UpdateChannel.Beta}>Beta</option>
                <option value={UpdateChannel.Nightly}>Nightly</option>
              </select>
            </div>
          </div>
          {updateInfo?.availableVersion && (
            <div className="mt-4">
              <InlineBanner
                tone="info"
                message={`Preview build ${updateInfo.availableVersion} staged for UpdateState ${updateInfo.state}.`}
              />
            </div>
          )}
        </SectionCard>

        <SectionCard title="Simulate UpdateState (0..7)" description="Preview updater UI states locally without contacting external servers.">
          <div className="flex flex-wrap gap-2">
            {([0, 1, 2, 3, 4, 5, 6, 7] as UpdateState[]).map((st) => (
              <button
                key={st}
                type="button"
                onClick={() => void sieveWireBridge.updates.simulateUpdateState(st).then(setUpdateInfo)}
                className={`px-2.5 py-1.5 rounded-lg text-xs font-medium border cursor-pointer ${
                  updateInfo?.state === st
                    ? 'border-[var(--sw-accent)] bg-[var(--sw-accent)] text-white'
                    : 'border-[var(--sw-border)] text-[var(--sw-ink)] hover:bg-[var(--sw-surface-muted)]'
                }`}
              >
                {UPDATE_STATE_LABELS[st]}
              </button>
            ))}
          </div>
        </SectionCard>
      </div>
    );
  }

  // --- IMPORT / EXPORT ---
  if (route === RouteName.SettingsImport) {
    const handleExport = async () => {
      const json = await sieveWireBridge.settings.exportSettings();
      const blob = new Blob([json], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'sievewire-settings-1370.json';
      a.click();
      URL.revokeObjectURL(url);
      setBanner({ tone: 'success', msg: 'Settings exported as SchemeVersion 1370 JSON.' });
    };
    const handleImport = async () => {
      const res = await sieveWireBridge.settings.importSettings(importText);
      showResult(res, 'Settings imported successfully.');
    };
    return (
      <div className="space-y-5">
        <PageHeader
          title="Import & Export Settings"
          subtitle="Portable SchemeVersion 1370 JSON backups stored locally."
          actions={
            <button
              type="button"
              onClick={() => void handleExport()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-[var(--sw-accent)] text-white cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              Export JSON
            </button>
          }
        />
        {banner && <InlineBanner tone={banner.tone} message={banner.msg} onDismiss={() => setBanner(null)} />}
        <SectionCard title="Restore from JSON">
          <textarea
            value={importText}
            onChange={(e) => setImportText(e.target.value)}
            rows={8}
            placeholder='{"schemeVersion": "1370", ...}'
            className="w-full p-3 rounded-lg text-xs font-mono border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
          />
          <button
            type="button"
            onClick={() => void handleImport()}
            className="mt-3 inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-[var(--sw-accent)] text-white cursor-pointer"
          >
            <Upload className="w-3.5 h-3.5" />
            Validate & Import JSON
          </button>
        </SectionCard>
      </div>
    );
  }

  // --- ABOUT ---
  if (route === RouteName.SettingsAbout) {
    return (
      <div className="space-y-5">
        <PageHeader title="About SieveWire" subtitle="100% free, open-source, zero-telemetry privacy suite for Windows." />
        <SectionCard title="SieveWire v0.2.0 (Phase 2 Preview)">
          <div className="space-y-3 text-xs text-[var(--sw-ink-muted)] leading-relaxed">
            <p className="text-[var(--sw-ink)] font-medium">
              Zero telemetry · Zero accounts · Zero licensing · Zero paywalls.
            </p>
            <p>
              Built clean-room with Rust, Tauri v2, WebView2 (destroyed when minimized to tray for ~0 MB idle UI RAM),
              Wintun, and boringtun for optional BYO WireGuard tunnels.
            </p>
            <div className="pt-2 border-t border-[var(--sw-border-subtle)] grid grid-cols-1 sm:grid-cols-2 gap-2 font-mono text-[11px]">
              <div>SchemeVersion: 1370</div>
              <div>ProtocolVersion: 2</div>
              <div>Identifier: com.sievewire.app</div>
              <div>License: Open Source (MIT / Apache-2.0)</div>
            </div>
          </div>
        </SectionCard>
      </div>
    );
  }

  // --- APPLICATION SETTINGS (DEFAULT) ---
  return (
    <div className="space-y-5">
      <PageHeader
        title="Application Settings"
        subtitle="Startup, WebView2 tray lifecycle, appearance, localization, and backup controls."
        actions={
          <button
            type="button"
            onClick={() => setWizardOpen(true)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] cursor-pointer"
          >
            <Sparkles className="w-3.5 h-3.5" />
            Run Setup Wizard
          </button>
        }
      />

      {banner && <InlineBanner tone={banner.tone} message={banner.msg} onDismiss={() => setBanner(null)} />}

      <SectionCard title="General & Idle Footprint">
        <SettingRow
          title="Launch at Windows startup"
          description="Starts the lightweight Rust service automatically when you sign in."
          control={
            <Switch
              checked={gs.isRunOnStartup}
              onChange={(v) => void sieveWireBridge.settings.setGeneralSettings({ isRunOnStartup: v })}
            />
          }
        />
        <SettingRow
          title="Minimize to system tray"
          description="Destroys the WebView2 UI window when closed to tray for ~0 MB idle UI RAM."
          control={
            <Switch
              checked={ns.minimizeToTray}
              onChange={(v) => void sieveWireBridge.network.setSettings({ minimizeToTray: v })}
            />
          }
        />
        <SettingRow
          title="Automatic filter updates"
          description={`Refreshes subscribed lists every ${gs.filtersUpdatePeriodHours} hours with SHA-256 verification.`}
          control={
            <Switch
              checked={gs.isAutoUpdateEnabled}
              onChange={(v) => void sieveWireBridge.settings.setGeneralSettings({ isAutoUpdateEnabled: v })}
            />
          }
        />
      </SectionCard>

      <SectionCard title="Appearance & Language">
        <SettingRow
          title="Theme"
          description="Switch between Light, Dark, or follow Windows system appearance."
          control={
            <select
              value={gs.theme}
              onChange={(e) => void setTheme(e.target.value as ThemePreference)}
              className="px-3 py-1.5 rounded-lg text-xs border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
            >
              <option value="system">System</option>
              <option value="light">Light</option>
              <option value="dark">Dark</option>
            </select>
          }
        />
        <SettingRow
          title="Interface Language (38 locales incl. RTL)"
          description="Automatically flips layout direction (dir='rtl') for Arabic, Persian, and Hebrew."
          control={
            <select
              value={gs.locale}
              onChange={(e) => void setLocale(e.target.value)}
              className="px-3 py-1.5 rounded-lg text-xs border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
            >
              {SUPPORTED_LOCALES.map((loc) => (
                <option key={loc.code} value={loc.code}>
                  {loc.name} ({loc.code}){loc.rtl ? ' · RTL' : ''}
                </option>
              ))}
            </select>
          }
        />
      </SectionCard>

      <SectionCard title="Backup & Reset">
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => navigate(RouteName.SettingsImport)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            Export / Import JSON
          </button>
          <button
            type="button"
            onClick={() => setResetConfirmOpen(true)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium text-red-600 dark:text-red-400 border border-red-500/30 hover:bg-red-500/10 cursor-pointer"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            Reset All to Defaults
          </button>
        </div>
      </SectionCard>

      <ConfirmDialog
        open={resetConfirmOpen}
        title="Reset all SieveWire settings?"
        description="This restores every protection module, DNS upstream, Stealth Mode flag, app rule, and advanced knob back to factory defaults."
        confirmLabel="Reset Everything"
        destructive
        onCancel={() => setResetConfirmOpen(false)}
        onConfirm={() => {
          setResetConfirmOpen(false);
          void sieveWireBridge.settings.resetAllToDefaults().then(() =>
            setBanner({ tone: 'success', msg: 'All settings reset to clean-room defaults.' })
          );
        }}
      />
    </div>
  );
}

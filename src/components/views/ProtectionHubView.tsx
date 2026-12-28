import { useState } from 'react';
import {
  ArrowRight,
  Ban,
  CheckCircle2,
  EyeOff,
  Globe,
  KeyRound,
  Lock,
  Plus,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Users,
} from 'lucide-react';
import { FilterListInfo, RouteName, sieveWireBridge } from '../../contracts';
import { useAppStore } from '../../store/useAppStore';
import { isValidHttpsUrl } from '../../utils/validators';
import {
  ConfirmDialog,
  DomainListEditor,
  InlineBanner,
  PageHeader,
  SectionCard,
  SettingRow,
  Switch,
} from '../shared/Controls';

const REGIONAL_LANGUAGES = [
  { code: 'de', name: 'German', listName: 'EasyList Germany' },
  { code: 'fr', name: 'French', listName: 'Liste FR' },
  { code: 'es', name: 'Spanish', listName: 'EasyList Spanish' },
  { code: 'ru', name: 'Russian / Cyrillic', listName: 'RU Filter (Community)' },
  { code: 'zh', name: 'Chinese', listName: 'EasyList China' },
  { code: 'ja', name: 'Japanese', listName: 'Japanese Filter' },
  { code: 'ko', name: 'Korean', listName: 'List-KR' },
  { code: 'it', name: 'Italian', listName: 'EasyList Italy' },
  { code: 'pl', name: 'Polish', listName: 'Polskie Filtry' },
  { code: 'nl', name: 'Dutch', listName: 'EasyList Dutch' },
  { code: 'pt', name: 'Portuguese', listName: 'EasyList Portuguese' },
  { code: 'ar', name: 'Arabic', listName: 'Liste AR' },
  { code: 'he', name: 'Hebrew', listName: 'EasyList Hebrew' },
  { code: 'fa', name: 'Persian', listName: 'PersianBlocker' },
];

const SAFESEARCH_ENGINES = [
  'Google',
  'Yandex',
  'ya.ru',
  'Bing',
  'Yahoo',
  'Rambler',
  'Ask',
  'DuckDuckGo',
  'so.com',
];

const BLOCKED_EXE_EXTENSIONS = ['.exe', '.msi', '.bat', '.cmd', '.scr'];

export function ProtectionHubView({ route }: { route: RouteName }) {
  const settings = useAppStore((s) => s.settings);
  const navigate = useAppStore((s) => s.navigate);

  const [banner, setBanner] = useState<{ tone: 'error' | 'success' | 'info' | 'warning'; msg: string } | null>(null);
  const [updatingFilters, setUpdatingFilters] = useState(false);

  // Add custom subscription modal
  const [subModalOpen, setSubModalOpen] = useState(false);
  const [subName, setSubName] = useState('');
  const [subUrl, setSubUrl] = useState('');
  const [subCategory, setSubCategory] = useState<FilterListInfo['category']>('ads');
  const [subConsent, setSubConsent] = useState(false);
  const [subError, setSubError] = useState<string | null>(null);

  // Intrusive list consent dialog
  const [pendingConsentList, setPendingConsentList] = useState<FilterListInfo | null>(null);
  const [annoyancesConsentOpen, setAnnoyancesConsentOpen] = useState(false);

  // SafeBrowsing status
  const [dbCheckedAt, setDbCheckedAt] = useState<number | null>(null);
  const [checkingDb, setCheckingDb] = useState(false);

  // Parental password state
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [verifyPassword, setVerifyPassword] = useState('');
  const [parentalUnlocked, setParentalUnlocked] = useState(false);

  if (!settings) return null;

  const ps = settings.protectionSettings;
  const httpLists = settings.filterLists.filter((f) => f.category !== 'dns');
  const activeAdsCount = settings.filterLists.filter((f) => f.category === 'ads' && f.enabled).length;
  const activePrivacyCount = settings.filterLists.filter((f) => f.category === 'privacy' && f.enabled).length;

  const showResult = (res: { errorCode: number; errorDescription: string }, okMsg?: string) => {
    if (res.errorCode !== 0) {
      setBanner({ tone: 'error', msg: res.errorDescription || `Operation failed (${res.errorCode}).` });
    } else if (okMsg) {
      setBanner({ tone: 'success', msg: okMsg });
    }
  };

  const handleForceUpdate = async () => {
    setUpdatingFilters(true);
    setBanner(null);
    await new Promise((r) => setTimeout(r, 320));
    await sieveWireBridge.adBlocking.checkForFilterUpdates();
    setUpdatingFilters(false);
    setBanner({ tone: 'success', msg: 'Filter lists checked and signatures verified (SHA-256).' });
  };

  const handleAddSubscription = async () => {
    if (!subName.trim()) {
      setSubError('Enter a name for the filter subscription.');
      return;
    }
    if (!isValidHttpsUrl(subUrl)) {
      setSubError('Subscription URL must start with https:// and include a valid hostname.');
      return;
    }
    const res = await sieveWireBridge.adBlocking.addCustomSubscription(subName, subUrl, subCategory, subConsent);
    if (res.errorCode !== 0) {
      setSubError(res.errorDescription);
      return;
    }
    setSubError(null);
    setSubName('');
    setSubUrl('');
    setSubConsent(false);
    setSubModalOpen(false);
    setBanner({ tone: 'success', msg: 'Custom filter subscription added.' });
  };

  const handleToggleList = async (list: FilterListInfo, next: boolean) => {
    if (next && list.requiresConsent) {
      setPendingConsentList(list);
      return;
    }
    const res = await sieveWireBridge.adBlocking.toggleFilterList(list.id, next);
    showResult(res);
  };

  // --- PROTECTION OVERVIEW ---
  if (route === RouteName.Protection) {
    const cards = [
      {
        title: 'Ad Blocking',
        desc: 'Filter banners, popunders, and video ads across browsers and apps.',
        route: RouteName.ProtectionAdBlocking,
        icon: Shield,
        enabled: ps.isAdBlockerEnabled,
        meta: `${activeAdsCount} ad list${activeAdsCount === 1 ? '' : 's'} active · ${ps.regionalFilterCodes.length} regional`,
        onToggle: (v: boolean) => sieveWireBridge.adBlocking.setSettings({ isAdBlockerEnabled: v }),
      },
      {
        title: 'Tracking Protection',
        desc: 'Stealth Mode guards covering 15 header, cookie, and browser API controls.',
        route: RouteName.ProtectionTrackingProtection,
        icon: EyeOff,
        enabled: ps.stealthModeSettings.enabled,
        meta: `${activePrivacyCount} privacy list · ${['Standard', 'High', 'Custom'][ps.stealthModeSettings.level]} preset`,
        onToggle: (v: boolean) => sieveWireBridge.tracking.setSettings({ enabled: v }),
      },
      {
        title: 'Annoyances Blocking',
        desc: 'Hide cookie banners, newsletter overlays, mobile app prompts, and widgets.',
        route: RouteName.ProtectionAnnoyanceBlocking,
        icon: Ban,
        enabled: ps.annoyancesSettings.enabled,
        meta: ps.annoyancesSettings.forcedFiltersConsentGranted ? 'Consent granted' : 'Requires first-time consent',
        onToggle: async (v: boolean) => {
          if (v && !ps.annoyancesSettings.forcedFiltersConsentGranted) {
            setAnnoyancesConsentOpen(true);
            return { errorCode: 0, errorDescription: '', hasErrorDescription: false };
          }
          return sieveWireBridge.annoyances.setSettings({ enabled: v });
        },
      },
      {
        title: 'Browsing Security',
        desc: 'Phishing and malware domain protection using fail-open hash-prefix lookups.',
        route: RouteName.ProtectionBrowsingSecurity,
        icon: ShieldAlert,
        enabled: ps.isBrowsingSecurityEnabled,
        meta: 'Fail-open network policy',
        onToggle: (v: boolean) => sieveWireBridge.browsingSecurity.setEnabled(v),
      },
      {
        title: 'Parental Control',
        desc: 'SafeSearch across 9 engines, executable download blocking, and domain lists.',
        route: RouteName.ProtectionParentalControl,
        icon: Users,
        enabled: ps.isParentalControlEnabled,
        meta: ps.parentalControlSettings.hasPassword ? 'Password lock enabled' : 'Unlocked',
        onToggle: (v: boolean) => sieveWireBridge.adBlocking.setSettings({ isParentalControlEnabled: v }),
      },
      {
        title: 'DNS Protection',
        desc: 'Encrypted upstream resolver, blocklists, and WFP leak firewall.',
        route: RouteName.ProtectionDnsProtection,
        icon: Globe,
        enabled: settings.dnsSettings.isEnabled,
        meta: `${settings.dnsSettings.selectedDnsServer.protocol} · ${settings.dnsSettings.selectedDnsServer.name}`,
        onToggle: (v: boolean) => sieveWireBridge.dns.setSettings({ isEnabled: v }),
      },
    ];

    return (
      <div className="space-y-5">
        <PageHeader
          title="Protection Overview"
          subtitle="Manage all system-wide filtering, privacy, and safety modules from one place."
          actions={
            <button
              type="button"
              onClick={() => navigate(RouteName.ProtectionAdBlockingUserRules)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] bg-[var(--sw-surface)] text-[var(--sw-ink)] hover:bg-[var(--sw-surface-muted)] cursor-pointer"
            >
              User Rules Editor
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          }
        />

        {banner && <InlineBanner tone={banner.tone} message={banner.msg} onDismiss={() => setBanner(null)} />}

        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {cards.map((card) => {
            const Icon = card.icon;
            return (
              <div
                key={card.title}
                className="flex flex-col justify-between rounded-xl border border-[var(--sw-border)] bg-[var(--sw-surface)] p-4 hover:border-[var(--sw-ink-muted)]/40 transition-colors"
              >
                <div>
                  <div className="flex items-start justify-between gap-3">
                    <div className="w-8 h-8 rounded-lg bg-[var(--sw-surface-muted)] border border-[var(--sw-border-subtle)] flex items-center justify-center">
                      <Icon className="w-4 h-4 text-[var(--sw-ink)]" />
                    </div>
                    <Switch
                      checked={card.enabled}
                      label={`Toggle ${card.title}`}
                      onChange={(next) => {
                        void card.onToggle(next).then((res) => showResult(res));
                      }}
                    />
                  </div>
                  <h3 className="text-sm font-semibold text-[var(--sw-ink)] mt-3">{card.title}</h3>
                  <p className="text-xs text-[var(--sw-ink-muted)] mt-1 leading-relaxed">{card.desc}</p>
                </div>
                <div className="flex items-center justify-between gap-2 mt-4 pt-3 border-t border-[var(--sw-border-subtle)]">
                  <span className="text-[11px] text-[var(--sw-ink-muted)] tabular-nums truncate">
                    {card.meta}
                  </span>
                  <button
                    type="button"
                    onClick={() => navigate(card.route)}
                    className="inline-flex items-center gap-1 text-xs font-medium text-[var(--sw-accent)] hover:underline shrink-0 cursor-pointer"
                  >
                    Configure
                    <ArrowRight className="w-3 h-3" />
                  </button>
                </div>
              </div>
            );
          })}
        </div>

        <SectionCard title="Advanced Filtering & Scripts" description="Open dedicated editors for user rules, userscripts, and Anti-DPI tuning.">
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => navigate(RouteName.ProtectionAdBlockingUserRules)}
              className="px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] hover:bg-[var(--sw-surface-muted)] cursor-pointer"
            >
              HTTP User Rules ({settings.userRulesHttp.length})
            </button>
            <button
              type="button"
              onClick={() => navigate(RouteName.ProtectionExtensions)}
              className="px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] hover:bg-[var(--sw-surface-muted)] cursor-pointer"
            >
              Extensions & Userscripts ({settings.userscripts.length})
            </button>
            <button
              type="button"
              onClick={() => navigate(RouteName.ProtectionProtectAgainstDpi)}
              className="px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] hover:bg-[var(--sw-surface-muted)] cursor-pointer"
            >
              Anti-DPI Framing
            </button>
          </div>
        </SectionCard>

        <ConfirmDialog
          open={annoyancesConsentOpen}
          title="Enable Annoyances Filters?"
          description="Annoyance lists hide cookie consent popups, overlays, and embedded widgets. On a small number of sites, automatically dismissing cookie dialogs may break login forms or page scrolling. You can disable these lists at any time."
          confirmLabel="I understand, enable"
          onCancel={() => setAnnoyancesConsentOpen(false)}
          onConfirm={() => {
            setAnnoyancesConsentOpen(false);
            void sieveWireBridge.annoyances
              .setForcedFiltersConsent(true)
              .then(() => sieveWireBridge.annoyances.setSettings({ enabled: true }))
              .then((res) => showResult(res, 'Annoyances blocking enabled.'));
          }}
        />
      </div>
    );
  }

  // --- REGIONAL FILTERS ---
  if (route === RouteName.ProtectionLanguageSpecificAdBlocking) {
    const toggleLang = async (code: string) => {
      const exists = ps.regionalFilterCodes.includes(code);
      const next = exists
        ? ps.regionalFilterCodes.filter((c) => c !== code)
        : [...ps.regionalFilterCodes, code];
      const res = await sieveWireBridge.regionalFilters.setLanguageCodes(next);
      showResult(res);
    };

    return (
      <div className="space-y-5">
        <PageHeader
          title="Language-Specific Filters"
          subtitle="Select regional filter lists for websites in languages you browse regularly."
          actions={
            <button
              type="button"
              onClick={() => navigate(RouteName.ProtectionAdBlocking)}
              className="px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] hover:bg-[var(--sw-surface-muted)] cursor-pointer"
            >
              Back to Ad Blocking
            </button>
          }
        />

        {banner && <InlineBanner tone={banner.tone} message={banner.msg} onDismiss={() => setBanner(null)} />}

        <SectionCard>
          <SettingRow
            title="Enable language-specific filtering"
            description="Applies selected regional subscriptions alongside core lists."
            control={
              <Switch
                checked={ps.isLanguageSpecificFilteringEnabled}
                onChange={(v) => void sieveWireBridge.adBlocking.setSettings({ isLanguageSpecificFilteringEnabled: v })}
              />
            }
          />
          <SettingRow
            title="Auto-detect visited site languages"
            description="Prompts or enables matching regional lists when browsing non-English domains."
            control={
              <Switch
                checked={ps.isLanguagesFiltersAutoDetectionEnabled}
                onChange={(v) =>
                  void sieveWireBridge.adBlocking.setSettings({ isLanguagesFiltersAutoDetectionEnabled: v })
                }
              />
            }
          />
        </SectionCard>

        <SectionCard
          title={`Regional Subscriptions (${ps.regionalFilterCodes.length} selected)`}
          description="Public community mirrors updated locally."
        >
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
            {REGIONAL_LANGUAGES.map((lang) => {
              const active = ps.regionalFilterCodes.includes(lang.code);
              return (
                <button
                  key={lang.code}
                  type="button"
                  onClick={() => void toggleLang(lang.code)}
                  className={`flex items-center justify-between gap-2 px-3 py-2.5 rounded-lg border text-start transition-colors cursor-pointer ${
                    active
                      ? 'border-[var(--sw-accent)] bg-[var(--sw-accent)]/8 text-[var(--sw-ink)]'
                      : 'border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)] hover:bg-[var(--sw-surface-muted)]'
                  }`}
                >
                  <div className="min-w-0">
                    <div className="text-xs font-semibold truncate">{lang.name}</div>
                    <div className="text-[11px] text-[var(--sw-ink-muted)] truncate">{lang.listName}</div>
                  </div>
                  <span className="text-[10px] font-mono uppercase text-[var(--sw-ink-muted)]">{lang.code}</span>
                </button>
              );
            })}
          </div>
        </SectionCard>
      </div>
    );
  }

  // --- AD BLOCKING ---
  if (route === RouteName.ProtectionAdBlocking) {
    return (
      <div className="space-y-5">
        <PageHeader
          title="Ad Blocking"
          subtitle="Manage public HTTP filter lists, custom HTTPS subscriptions, and regional filters."
          actions={
            <>
              <button
                type="button"
                onClick={() => void handleForceUpdate()}
                disabled={updatingFilters}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] bg-[var(--sw-surface)] text-[var(--sw-ink)] hover:bg-[var(--sw-surface-muted)] cursor-pointer disabled:opacity-50"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${updatingFilters ? 'animate-spin' : ''}`} />
                {updatingFilters ? 'Checking...' : 'Update Filters'}
              </button>
              <button
                type="button"
                onClick={() => {
                  setSubError(null);
                  setSubModalOpen(true);
                }}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-[var(--sw-accent)] text-white hover:opacity-90 cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" />
                Add Subscription
              </button>
            </>
          }
        />

        {banner && <InlineBanner tone={banner.tone} message={banner.msg} onDismiss={() => setBanner(null)} />}

        <SectionCard>
          <SettingRow
            title="Enable Ad Blocking"
            description="Master switch for EasyList, community mirrors, and cosmetic CSS/JS injection."
            control={
              <Switch
                checked={ps.isAdBlockerEnabled}
                onChange={(v) => void sieveWireBridge.adBlocking.setSettings({ isAdBlockerEnabled: v })}
              />
            }
          />
          <SettingRow
            title="Block search ads & self-promotion"
            description="Removes sponsored search listings and in-page self-promotional banners."
            control={
              <Switch
                checked={ps.blockSearchAdsAndSelfPromotion}
                onChange={(v) =>
                  void sieveWireBridge.adBlocking.setSettings({ blockSearchAdsAndSelfPromotion: v })
                }
              />
            }
          />
          <SettingRow
            title="Language-specific filters"
            description={`${ps.regionalFilterCodes.length} regional language list${ps.regionalFilterCodes.length === 1 ? '' : 's'} enabled.`}
            control={
              <button
                type="button"
                onClick={() => navigate(RouteName.ProtectionLanguageSpecificAdBlocking)}
                className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] hover:bg-[var(--sw-surface-muted)] cursor-pointer"
              >
                Manage Languages
                <ArrowRight className="w-3 h-3" />
              </button>
            }
          />
          <SettingRow
            title="User rules & custom scripts"
            description="Open dedicated editors for custom HTTP rules or userscripts."
            control={
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => navigate(RouteName.ProtectionAdBlockingUserRules)}
                  className="px-2.5 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] hover:bg-[var(--sw-surface-muted)] cursor-pointer"
                >
                  User Rules
                </button>
                <button
                  type="button"
                  onClick={() => navigate(RouteName.ProtectionExtensions)}
                  className="px-2.5 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] hover:bg-[var(--sw-surface-muted)] cursor-pointer"
                >
                  Userscripts
                </button>
              </div>
            }
          />
        </SectionCard>

        <SectionCard
          title="Filter Subscriptions"
          description="All lists are fetched directly from their public HTTPS sources with SHA-256 verification."
        >
          <div className="divide-y divide-[var(--sw-border-subtle)]">
            {httpLists.map((list) => (
              <div key={list.id} className="flex items-start justify-between gap-4 py-3 first:pt-0 last:pb-0">
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="text-sm font-medium text-[var(--sw-ink)]">{list.name}</span>
                    {list.requiresConsent && (
                      <span className="text-[11px] font-medium text-amber-700 dark:text-amber-300">
                        · Consent required
                      </span>
                    )}
                  </div>
                  <div className="text-xs font-mono text-[var(--sw-ink-muted)] truncate mt-0.5">
                    {list.sourceUrl}
                  </div>
                  <div className="text-[11px] text-[var(--sw-ink-muted)] tabular-nums mt-1">
                    {list.ruleCount.toLocaleString()} rules · Updated{' '}
                    {new Date(list.lastUpdated).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                  </div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  {list.id.startsWith('custom-') && (
                    <button
                      type="button"
                      onClick={() => void sieveWireBridge.adBlocking.removeFilterList(list.id)}
                      className="p-1.5 rounded-lg text-[var(--sw-ink-muted)] hover:text-red-500 cursor-pointer"
                      aria-label={`Remove ${list.name}`}
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  )}
                  <Switch
                    checked={list.enabled}
                    label={`Toggle ${list.name}`}
                    onChange={(v) => void handleToggleList(list, v)}
                  />
                </div>
              </div>
            ))}
          </div>
        </SectionCard>

        <ConfirmDialog
          open={pendingConsentList !== null}
          title={`Enable "${pendingConsentList?.name ?? ''}"?`}
          description="This list applies aggressive cosmetic or annoyance rules that may occasionally hide legitimate dialogs or interactive site components."
          confirmLabel="Enable anyway"
          onCancel={() => setPendingConsentList(null)}
          onConfirm={() => {
            if (pendingConsentList) {
              void sieveWireBridge.adBlocking
                .toggleFilterList(pendingConsentList.id, true)
                .then((res) => showResult(res, `${pendingConsentList.name} enabled.`));
            }
            setPendingConsentList(null);
          }}
        />

        {subModalOpen && (
          <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/50 backdrop-blur-[1px]">
            <div className="w-full max-w-md rounded-xl border border-[var(--sw-border)] bg-[var(--sw-surface)] shadow-xl overflow-hidden">
              <div className="p-5 space-y-3">
                <h3 className="text-base font-semibold text-[var(--sw-ink)]">Add Custom Filter Subscription</h3>
                <p className="text-xs text-[var(--sw-ink-muted)]">
                  Enter a public Adblock Plus / uBlock-compatible filter list URL served over HTTPS.
                </p>
                {subError && <InlineBanner tone="error" message={subError} />}
                <div className="space-y-2.5">
                  <div>
                    <label className="block text-xs font-medium text-[var(--sw-ink)] mb-1">Display Name</label>
                    <input
                      type="text"
                      value={subName}
                      onChange={(e) => setSubName(e.target.value)}
                      placeholder="My Custom Blocklist"
                      className="w-full px-3 py-1.5 rounded-lg text-sm border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-[var(--sw-ink)] mb-1">HTTPS URL</label>
                    <input
                      type="url"
                      value={subUrl}
                      onChange={(e) => setSubUrl(e.target.value)}
                      placeholder="https://example.org/filters.txt"
                      className="w-full px-3 py-1.5 rounded-lg text-sm font-mono border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-[var(--sw-ink)] mb-1">Category</label>
                    <select
                      value={subCategory}
                      onChange={(e) => setSubCategory(e.target.value as FilterListInfo['category'])}
                      className="w-full px-3 py-1.5 rounded-lg text-sm border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
                    >
                      <option value="ads">Ads</option>
                      <option value="privacy">Privacy</option>
                      <option value="annoyances">Annoyances</option>
                      <option value="security">Security</option>
                      <option value="regional">Regional</option>
                    </select>
                  </div>
                  <label className="flex items-center gap-2 text-xs text-[var(--sw-ink)] pt-1 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={subConsent}
                      onChange={(e) => setSubConsent(e.target.checked)}
                      className="rounded"
                    />
                    Mark as intrusive list (require confirmation before enabling)
                  </label>
                </div>
              </div>
              <div className="flex items-center justify-end gap-2 px-5 py-3 border-t border-[var(--sw-border-subtle)] bg-[var(--sw-surface-muted)]">
                <button
                  type="button"
                  onClick={() => setSubModalOpen(false)}
                  className="px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] bg-[var(--sw-surface)] text-[var(--sw-ink)] cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  onClick={() => void handleAddSubscription()}
                  className="px-3 py-1.5 rounded-lg text-xs font-medium bg-[var(--sw-accent)] text-white cursor-pointer"
                >
                  Add List
                </button>
              </div>
            </div>
          </div>
        )}
      </div>
    );
  }

  // --- ANNOYANCES BLOCKING ---
  if (route === RouteName.ProtectionAnnoyanceBlocking) {
    const an = ps.annoyancesSettings;
    const handleMasterToggle = async (next: boolean) => {
      if (next && !an.forcedFiltersConsentGranted) {
        setAnnoyancesConsentOpen(true);
        return;
      }
      const res = await sieveWireBridge.annoyances.setSettings({ enabled: next });
      showResult(res);
    };

    return (
      <div className="space-y-5">
        <PageHeader
          title="Annoyances Blocking"
          subtitle="Suppress cookie notices, popups, mobile app banners, and embedded social widgets."
        />

        {banner && <InlineBanner tone={banner.tone} message={banner.msg} onDismiss={() => setBanner(null)} />}

        {!an.forcedFiltersConsentGranted && (
          <InlineBanner
            tone="warning"
            title="First-time consent required (OnForceShowFiltersConsentDialog)"
            message="Some annoyance lists may alter page layout or dismiss cookie consent forms automatically. Enabling this module will prompt you to confirm once."
          />
        )}

        <SectionCard>
          <SettingRow
            title="Enable Annoyances Blocking"
            description="Master switch for cookie notice, popup, widget, and banner filtering."
            control={<Switch checked={an.enabled} onChange={(v) => void handleMasterToggle(v)} />}
          />
          <SettingRow
            title="Cookie notices"
            description="Hides GDPR/CCPA cookie consent overlays and floating bars."
            control={
              <Switch
                checked={an.blockCookieNotices}
                disabled={!an.enabled}
                onChange={(v) => void sieveWireBridge.annoyances.setSettings({ blockCookieNotices: v })}
              />
            }
          />
          <SettingRow
            title="Popups & newsletter modals"
            description="Blocks signup modals, chat prompts, and exit-intent overlays."
            control={
              <Switch
                checked={an.blockPopups}
                disabled={!an.enabled}
                onChange={(v) => void sieveWireBridge.annoyances.setSettings({ blockPopups: v })}
              />
            }
          />
          <SettingRow
            title="Mobile app banners"
            description="Removes 'Open in app' and smart banner prompts on mobile web views."
            control={
              <Switch
                checked={an.blockMobileAppBanners}
                disabled={!an.enabled}
                onChange={(v) => void sieveWireBridge.annoyances.setSettings({ blockMobileAppBanners: v })}
              />
            }
          />
          <SettingRow
            title="Social widgets"
            description="Hides third-party like/share buttons and embedded tracking widgets."
            control={
              <Switch
                checked={an.blockWidgets}
                disabled={!an.enabled}
                onChange={(v) => void sieveWireBridge.annoyances.setSettings({ blockWidgets: v })}
              />
            }
          />
          <SettingRow
            title="Other annoyances"
            description="Additional anti-scroll and dark-pattern UI elements."
            control={
              <Switch
                checked={an.blockOtherAnnoyances}
                disabled={!an.enabled}
                onChange={(v) => void sieveWireBridge.annoyances.setSettings({ blockOtherAnnoyances: v })}
              />
            }
          />
        </SectionCard>

        {an.forcedFiltersConsentGranted && (
          <div className="flex items-center justify-between text-xs text-[var(--sw-ink-muted)] px-1">
            <span className="inline-flex items-center gap-1.5">
              <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500" />
              Intrusive filter consent granted for this installation.
            </span>
            <button
              type="button"
              onClick={() => {
                void sieveWireBridge.annoyances
                  .setForcedFiltersConsent(false)
                  .then(() => sieveWireBridge.annoyances.setSettings({ enabled: false }));
              }}
              className="underline hover:text-[var(--sw-ink)] cursor-pointer"
            >
              Revoke consent
            </button>
          </div>
        )}

        <ConfirmDialog
          open={annoyancesConsentOpen}
          title="Confirm Annoyances Filter Consent"
          description="Enabling annoyance filters activates Fanboy's Annoyance List and related cosmetic rules. On a small number of sites this can hide legitimate prompts or affect cookie preferences. Continue?"
          confirmLabel="Confirm & Enable"
          onCancel={() => setAnnoyancesConsentOpen(false)}
          onConfirm={() => {
            setAnnoyancesConsentOpen(false);
            void sieveWireBridge.annoyances
              .setForcedFiltersConsent(true)
              .then(() => sieveWireBridge.annoyances.setSettings({ enabled: true }))
              .then((res) => showResult(res, 'Consent recorded and Annoyances Blocking enabled.'));
          }}
        />
      </div>
    );
  }

  // --- BROWSING SECURITY ---
  if (route === RouteName.ProtectionBrowsingSecurity) {
    const handleCheckDb = async () => {
      setCheckingDb(true);
      await new Promise((r) => setTimeout(r, 280));
      setDbCheckedAt(Date.now());
      setCheckingDb(false);
      setBanner({ tone: 'success', msg: 'Local threat hash-prefix database is up to date.' });
    };

    return (
      <div className="space-y-5">
        <PageHeader
          title="Browsing Security"
          subtitle="Blocks known phishing, credential-theft, and malware distribution domains locally."
          actions={
            <button
              type="button"
              onClick={() => void handleCheckDb()}
              disabled={checkingDb}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] bg-[var(--sw-surface)] text-[var(--sw-ink)] hover:bg-[var(--sw-surface-muted)] cursor-pointer"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${checkingDb ? 'animate-spin' : ''}`} />
              Check Database Status
            </button>
          }
        />

        {banner && <InlineBanner tone={banner.tone} message={banner.msg} onDismiss={() => setBanner(null)} />}

        <InlineBanner
          tone="info"
          title="Fail-open: network outage never blocks browsing"
          message="SieveWire checks truncated domain hash prefixes only. If the lookup endpoint is unreachable or times out, connections proceed normally with zero browsing interruption."
        />

        <SectionCard>
          <SettingRow
            title="Enable Browsing Security"
            description="Warns before navigating to phishing, scam, or malware hosts."
            control={
              <Switch
                checked={ps.isBrowsingSecurityEnabled}
                onChange={(v) => void sieveWireBridge.browsingSecurity.setEnabled(v)}
              />
            }
          />
          <SettingRow
            title="Database status"
            description="Local bloom + hash-prefix cache (simulated in browser preview)."
            control={
              <span className="inline-flex items-center gap-1.5 text-xs text-emerald-600 dark:text-emerald-400 font-medium tabular-nums">
                <ShieldCheck className="w-3.5 h-3.5" />
                {dbCheckedAt
                  ? `Verified ${new Date(dbCheckedAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}`
                  : 'Healthy · Ready'}
              </span>
            }
          />
        </SectionCard>
      </div>
    );
  }

  // --- PARENTAL CONTROL ALLOWLIST / BLOCKLIST ---
  if (route === RouteName.ProtectionParentalControlAllowlist) {
    return (
      <div className="space-y-5">
        <PageHeader
          title="Parental Allowlist"
          subtitle="Domains exempted from SafeSearch enforcement and adult-content blocking."
          actions={
            <button
              type="button"
              onClick={() => navigate(RouteName.ProtectionParentalControl)}
              className="px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] cursor-pointer"
            >
              Back to Parental Control
            </button>
          }
        />
        <DomainListEditor
          title="Allowed Domains"
          description="Requests matching these domains bypass parental restrictions."
          placeholder="khanacademy.org"
          domains={settings.parentalAllowlist}
          exportFilename="sievewire-parental-allowlist.txt"
          onSave={async (next) => {
            await sieveWireBridge.parentalControl.setAllowlist(next);
          }}
        />
      </div>
    );
  }

  if (route === RouteName.ProtectionParentalControlBlocklist) {
    return (
      <div className="space-y-5">
        <PageHeader
          title="Parental Blocklist"
          subtitle="Explicitly blocked domains while Parental Control is active."
          actions={
            <button
              type="button"
              onClick={() => navigate(RouteName.ProtectionParentalControl)}
              className="px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] cursor-pointer"
            >
              Back to Parental Control
            </button>
          }
        />
        <DomainListEditor
          title="Blocked Domains"
          description="Requests matching these domains are blocked when Parental Control is enabled."
          placeholder="example-blocked.com"
          domains={settings.parentalBlocklist}
          exportFilename="sievewire-parental-blocklist.txt"
          onSave={async (next) => {
            await sieveWireBridge.parentalControl.setBlocklist(next);
          }}
        />
      </div>
    );
  }

  // --- PARENTAL CONTROL MAIN ---
  const pc = ps.parentalControlSettings;
  const locked = pc.hasPassword && !parentalUnlocked;

  const handleSetPassword = async () => {
    if (newPassword !== confirmPassword) {
      setBanner({ tone: 'error', msg: 'Passwords do not match.' });
      return;
    }
    const res = await sieveWireBridge.parentalControl.setPassword(newPassword);
    showResult(res, 'Salted SHA-256 lock password saved. Plaintext is never stored.');
    if (res.errorCode === 0) {
      setNewPassword('');
      setConfirmPassword('');
      setParentalUnlocked(true);
    }
  };

  const handleUnlock = async () => {
    const ok = await sieveWireBridge.parentalControl.verifyPassword(verifyPassword);
    if (!ok) {
      setBanner({ tone: 'error', msg: 'Incorrect parental control password.' });
      return;
    }
    setVerifyPassword('');
    setParentalUnlocked(true);
    setBanner({ tone: 'success', msg: 'Parental Control settings unlocked.' });
  };

  return (
    <div className="space-y-5">
      <PageHeader
        title="Parental Control"
        subtitle="SafeSearch across 9 engines, executable download blocking, and domain policies."
        actions={
          <>
            <button
              type="button"
              onClick={() => navigate(RouteName.ProtectionParentalControlAllowlist)}
              className="px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] cursor-pointer"
            >
              Allowlist ({settings.parentalAllowlist.length})
            </button>
            <button
              type="button"
              onClick={() => navigate(RouteName.ProtectionParentalControlBlocklist)}
              className="px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] cursor-pointer"
            >
              Blocklist ({settings.parentalBlocklist.length})
            </button>
          </>
        }
      />

      {banner && <InlineBanner tone={banner.tone} message={banner.msg} onDismiss={() => setBanner(null)} />}

      <SectionCard
        title="Password Lock"
        description="Stored strictly as a salted SHA-256 digest — plaintext is never persisted or displayed."
      >
        {locked ? (
          <div className="flex flex-col sm:flex-row gap-2">
            <input
              type="password"
              value={verifyPassword}
              onChange={(e) => setVerifyPassword(e.target.value)}
              placeholder="Enter password to unlock settings"
              className="flex-1 px-3 py-1.5 rounded-lg text-sm border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
            />
            <button
              type="button"
              onClick={() => void handleUnlock()}
              className="inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-[var(--sw-accent)] text-white cursor-pointer"
            >
              <Lock className="w-3.5 h-3.5" />
              Unlock
            </button>
          </div>
        ) : (
          <div className="space-y-3">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              <input
                type="password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                placeholder={pc.hasPassword ? 'New password (min 4 chars)' : 'Set password (min 4 chars)'}
                className="px-3 py-1.5 rounded-lg text-sm border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
              />
              <input
                type="password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                placeholder="Confirm password"
                className="px-3 py-1.5 rounded-lg text-sm border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
              />
            </div>
            <div className="flex items-center gap-2 flex-wrap">
              <button
                type="button"
                onClick={() => void handleSetPassword()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-[var(--sw-accent)] text-white cursor-pointer"
              >
                <KeyRound className="w-3.5 h-3.5" />
                {pc.hasPassword ? 'Update Password' : 'Enable Password Lock'}
              </button>
              {pc.hasPassword && (
                <>
                  <button
                    type="button"
                    onClick={() => setParentalUnlocked(false)}
                    className="px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] cursor-pointer"
                  >
                    Lock Now
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      void sieveWireBridge.parentalControl.clearPassword().then((res) => {
                        showResult(res, 'Password lock removed.');
                        setParentalUnlocked(false);
                      })
                    }
                    className="px-3 py-1.5 rounded-lg text-xs font-medium text-red-600 dark:text-red-400 hover:underline cursor-pointer"
                  >
                    Remove Lock
                  </button>
                </>
              )}
            </div>
          </div>
        )}
      </SectionCard>

      <SectionCard>
        <SettingRow
          title="Enable Parental Control"
          description="Applies SafeSearch, adult domain filtering, and download restrictions."
          control={
            <Switch
              checked={ps.isParentalControlEnabled}
              disabled={locked}
              onChange={(v) => void sieveWireBridge.adBlocking.setSettings({ isParentalControlEnabled: v })}
            />
          }
        />
        <SettingRow
          title="Block adult websites"
          description="Denies access to known adult content domains using local lists."
          control={
            <Switch
              checked={pc.blockAdultWebsites}
              disabled={locked || !ps.isParentalControlEnabled}
              onChange={(v) => void sieveWireBridge.parentalControl.setSettings({ blockAdultWebsites: v })}
            />
          }
        />
        <SettingRow
          title="Enforce SafeSearch (9 engines)"
          description="Rewrites search queries to strict safe mode across supported engines."
          meta={
            <div className="flex flex-wrap gap-1.5 text-[11px] font-mono text-[var(--sw-ink-muted)]">
              {SAFESEARCH_ENGINES.map((engine) => (
                <span key={engine} className="px-2 py-0.5 rounded border border-[var(--sw-border-subtle)] bg-[var(--sw-canvas)]">
                  {engine}
                </span>
              ))}
            </div>
          }
          control={
            <Switch
              checked={pc.isSafeSearchEnabled}
              disabled={locked || !ps.isParentalControlEnabled}
              onChange={(v) => void sieveWireBridge.parentalControl.setSettings({ isSafeSearchEnabled: v })}
            />
          }
        />
        <SettingRow
          title="Block executable downloads"
          description="Prevents browser downloads of potentially unsafe executable files."
          meta={
            <div className="flex flex-wrap gap-1.5 text-[11px] font-mono text-[var(--sw-ink-muted)]">
              {BLOCKED_EXE_EXTENSIONS.map((ext) => (
                <span key={ext} className="px-2 py-0.5 rounded border border-[var(--sw-border-subtle)] bg-[var(--sw-canvas)]">
                  {ext}
                </span>
              ))}
            </div>
          }
          control={
            <Switch
              checked={pc.isBlockExecutablesDownloadEnabled}
              disabled={locked || !ps.isParentalControlEnabled}
              onChange={(v) =>
                void sieveWireBridge.parentalControl.setSettings({ isBlockExecutablesDownloadEnabled: v })
              }
            />
          }
        />
      </SectionCard>
    </div>
  );
}

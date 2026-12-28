import { useEffect, useState } from 'react';
import {
  Activity,
  ArrowRight,
  CheckCircle2,
  Edit3,
  Plus,
  RefreshCw,
  Shield,
  Trash2,
  XCircle,
} from 'lucide-react';
import {
  DnsBlockingMode,
  DnsServerEntry,
  RouteName,
  sieveWireBridge,
} from '../../contracts';
import { useAppStore } from '../../store/useAppStore';
import { isValidDnsUpstream, isValidFallbackDomain, isValidIpAddress } from '../../utils/validators';
import {
  DomainListEditor,
  InlineBanner,
  PageHeader,
  SectionCard,
  SettingRow,
  Switch,
} from '../shared/Controls';

const BLOCKING_MODES: { value: DnsBlockingMode; label: string }[] = [
  { value: DnsBlockingMode.Refused, label: 'REFUSED' },
  { value: DnsBlockingMode.NxDomain, label: 'NXDOMAIN' },
  { value: DnsBlockingMode.CustomIp, label: 'Custom IP' },
  { value: DnsBlockingMode.Unspecified, label: '0.0.0.0 / ::' },
];

export function DnsProtectionView({ route }: { route: RouteName }) {
  const settings = useAppStore((s) => s.settings);
  const navigate = useAppStore((s) => s.navigate);
  const selectedDnsUid = useAppStore((s) => s.selectedDnsUid);
  const setSelectedDnsUid = useAppStore((s) => s.setSelectedDnsUid);

  const [providers, setProviders] = useState<DnsServerEntry[]>([]);
  const [banner, setBanner] = useState<{ tone: 'error' | 'success' | 'info' | 'warning'; msg: string } | null>(null);
  const [testingUid, setTestingUid] = useState<string | null>(null);
  const [testResults, setTestResults] = useState<Record<string, { ok: boolean; latencyMs: number; error?: string }>>({});
  const [updatingLists, setUpdatingLists] = useState(false);

  // Edit / Add Custom DNS form
  const [formUid, setFormUid] = useState<string | null>(null);
  const [formName, setFormName] = useState('');
  const [formProtocol, setFormProtocol] = useState<DnsServerEntry['protocol']>('DoH');
  const [formAddress, setFormAddress] = useState('');
  const [formDesc, setFormDesc] = useState('');

  // Custom Blocking IP inputs
  const [customIpv4, setCustomIpv4] = useState('');
  const [customIpv6, setCustomIpv6] = useState('');

  useEffect(() => {
    void sieveWireBridge.dns.getProviders().then(setProviders);
  }, [settings?.dnsSettings.customDnsServers]);

  useEffect(() => {
    if (!settings) return;
    setCustomIpv4(settings.dnsSettings.customBlockingIpv4);
    setCustomIpv6(settings.dnsSettings.customBlockingIpv6);
  }, [settings?.dnsSettings.customBlockingIpv4, settings?.dnsSettings.customBlockingIpv6]);

  useEffect(() => {
    if (route === RouteName.ProtectionEditDnsServer) {
      const existing = providers.find((p) => p.uid === selectedDnsUid && p.isCustom);
      if (existing) {
        setFormUid(existing.uid);
        setFormName(existing.name);
        setFormProtocol(existing.protocol);
        setFormAddress(existing.address);
        setFormDesc(existing.description);
      } else {
        setFormUid(null);
        setFormName('');
        setFormProtocol('DoH');
        setFormAddress('');
        setFormDesc('');
      }
    }
  }, [route, selectedDnsUid, providers]);

  if (!settings) return null;
  const dns = settings.dnsSettings;
  const dnsLists = settings.filterLists.filter((f) => f.category === 'dns');

  const showResult = (res: { errorCode: number; errorDescription: string }, okMsg?: string) => {
    if (res.errorCode !== 0) {
      setBanner({ tone: 'error', msg: res.errorDescription });
    } else if (okMsg) {
      setBanner({ tone: 'success', msg: okMsg });
    }
  };

  const handleTest = async (server: DnsServerEntry) => {
    setTestingUid(server.uid);
    const result = await sieveWireBridge.dns.testUpstream(server);
    setTestResults((prev) => ({ ...prev, [server.uid]: result }));
    setTestingUid(null);
    if (!result.ok) {
      setBanner({ tone: 'error', msg: `Upstream test failed for ${server.name}: ${result.error}` });
    } else {
      setBanner({ tone: 'success', msg: `${server.name} responded in ${result.latencyMs} ms.` });
    }
  };

  const handleSaveServer = async () => {
    const check = isValidDnsUpstream(formAddress, formProtocol);
    if (!check.valid) {
      setBanner({ tone: 'error', msg: check.error ?? 'Invalid DNS upstream address.' });
      return;
    }
    const entry: DnsServerEntry = {
      uid: formUid ?? `custom-dns-${Date.now().toString(36)}`,
      name: formName.trim(),
      protocol: formProtocol,
      address: formAddress.trim(),
      description: formDesc.trim() || `Custom ${formProtocol} resolver`,
      features: ['encryption', 'custom'],
      isCustom: true,
    };
    const res = await sieveWireBridge.dns.addOrEditServer(entry);
    showResult(res, 'Custom DNS server saved.');
    if (res.errorCode === 0) {
      await sieveWireBridge.dns.selectServer(entry.uid);
      setSelectedDnsUid(entry.uid);
      navigate(RouteName.ProtectionDnsServer);
    }
  };

  // --- ALLOWLIST / BLOCKLIST ---
  if (route === RouteName.ProtectionDnsAllowlist) {
    return (
      <div className="space-y-5">
        <PageHeader
          title="DNS Allowlist"
          subtitle="Domains exempted from DNS blocklists."
          actions={
            <button
              type="button"
              onClick={() => navigate(RouteName.ProtectionDnsProtection)}
              className="px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] cursor-pointer"
            >
              Back to DNS
            </button>
          }
        />
        <DomainListEditor
          title="Allowed DNS Domains"
          description="Matches always resolve upstream regardless of active DNS blocklists."
          placeholder="example.org"
          domains={dns.dnsAllowlist}
          exportFilename="sievewire-dns-allowlist.txt"
          onSave={async (next) => {
            const res = await sieveWireBridge.dns.setSettings({ dnsAllowlist: next });
            showResult(res);
          }}
        />
      </div>
    );
  }

  if (route === RouteName.ProtectionDnsBlocklist) {
    return (
      <div className="space-y-5">
        <PageHeader
          title="DNS Blocklist"
          subtitle="Domains explicitly blocked at the DNS layer."
          actions={
            <button
              type="button"
              onClick={() => navigate(RouteName.ProtectionDnsProtection)}
              className="px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] cursor-pointer"
            >
              Back to DNS
            </button>
          }
        />
        <DomainListEditor
          title="Blocked DNS Domains"
          description="Returns configured blocking mode response immediately from local proxy."
          placeholder="tracker.example.com"
          domains={dns.dnsBlocklist}
          exportFilename="sievewire-dns-blocklist.txt"
          onSave={async (next) => {
            const res = await sieveWireBridge.dns.setSettings({ dnsBlocklist: next });
            showResult(res);
          }}
        />
      </div>
    );
  }

  // --- DNS FILTERS ---
  if (route === RouteName.ProtectionDnsFilters) {
    return (
      <div className="space-y-5">
        <PageHeader
          title="DNS Blocklists"
          subtitle="Public DNS-level lists including OISD, HaGeZi Multi, and StevenBlack Hosts."
          actions={
            <>
              <button
                type="button"
                onClick={() => navigate(RouteName.ProtectionDnsProtection)}
                className="px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] cursor-pointer"
              >
                Back to DNS
              </button>
              <button
                type="button"
                onClick={() => {
                  setUpdatingLists(true);
                  void sieveWireBridge.adBlocking.checkForFilterUpdates().then(() => {
                    setUpdatingLists(false);
                    setBanner({ tone: 'success', msg: 'DNS blocklists checked and verified.' });
                  });
                }}
                disabled={updatingLists}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-[var(--sw-accent)] text-white cursor-pointer"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${updatingLists ? 'animate-spin' : ''}`} />
                Update Lists
              </button>
            </>
          }
        />
        {banner && <InlineBanner tone={banner.tone} message={banner.msg} onDismiss={() => setBanner(null)} />}

        <SectionCard>
          <SettingRow
            title="Enable DNS blocklist filtering"
            description="Evaluates DNS queries against enabled blocklists before forwarding upstream."
            control={
              <Switch
                checked={dns.dnsFiltersEnabled}
                onChange={(v) => void sieveWireBridge.dns.setSettings({ dnsFiltersEnabled: v })}
              />
            }
          />
        </SectionCard>

        <SectionCard title="Subscribed DNS Lists">
          <div className="divide-y divide-[var(--sw-border-subtle)]">
            {dnsLists.map((list) => (
              <div key={list.id} className="flex items-start justify-between gap-4 py-3 first:pt-0 last:pb-0">
                <div className="min-w-0 flex-1">
                  <div className="text-sm font-medium text-[var(--sw-ink)]">{list.name}</div>
                  <div className="text-xs font-mono text-[var(--sw-ink-muted)] truncate mt-0.5">{list.sourceUrl}</div>
                  <div className="text-[11px] text-[var(--sw-ink-muted)] tabular-nums mt-1">
                    {list.ruleCount.toLocaleString()} domains · SHA-256 verified
                  </div>
                </div>
                <Switch
                  checked={list.enabled}
                  disabled={!dns.dnsFiltersEnabled}
                  label={`Toggle ${list.name}`}
                  onChange={(v) => void sieveWireBridge.adBlocking.toggleFilterList(list.id, v)}
                />
              </div>
            ))}
          </div>
        </SectionCard>
      </div>
    );
  }

  // --- EDIT / ADD DNS SERVER ---
  if (route === RouteName.ProtectionEditDnsServer) {
    const previewTest = testResults['__form'];
    return (
      <div className="space-y-5">
        <PageHeader
          title={formUid ? 'Edit Custom DNS Server' : 'Add Custom DNS Server'}
          subtitle="Supports Plain IP, DoH (https://), DoT (tls://), DoQ (quic://), DNSCrypt, and sdns:// stamps."
          actions={
            <button
              type="button"
              onClick={() => navigate(RouteName.ProtectionDnsServer)}
              className="px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] cursor-pointer"
            >
              Cancel
            </button>
          }
        />

        {banner && <InlineBanner tone={banner.tone} message={banner.msg} onDismiss={() => setBanner(null)} />}

        <SectionCard title="Upstream Configuration">
          <div className="space-y-3.5 max-w-xl">
            <div>
              <label className="block text-xs font-medium text-[var(--sw-ink)] mb-1">Display Name</label>
              <input
                type="text"
                value={formName}
                onChange={(e) => setFormName(e.target.value)}
                placeholder="NextDNS Personal"
                className="w-full px-3 py-1.5 rounded-lg text-sm border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-[var(--sw-ink)] mb-1">Protocol</label>
              <select
                value={formProtocol}
                onChange={(e) => setFormProtocol(e.target.value as DnsServerEntry['protocol'])}
                className="w-full px-3 py-1.5 rounded-lg text-sm border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
              >
                <option value="DoH">DoH (DNS-over-HTTPS · https:// or sdns://)</option>
                <option value="DoT">DoT (DNS-over-TLS · tls:// or sdns://)</option>
                <option value="DoQ">DoQ (DNS-over-QUIC · quic:// or sdns://)</option>
                <option value="DNSCrypt">DNSCrypt (sdns:// stamp)</option>
                <option value="Plain">Plain (UDP/TCP IP address)</option>
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-[var(--sw-ink)] mb-1">Upstream URL or Stamp</label>
              <input
                type="text"
                value={formAddress}
                onChange={(e) => setFormAddress(e.target.value)}
                placeholder={
                  formProtocol === 'DoH'
                    ? 'https://dns.nextdns.io/your-id'
                    : formProtocol === 'DoT'
                    ? 'tls://dns.quad9.net:853'
                    : formProtocol === 'DoQ'
                    ? 'quic://dns.mullvad.net:853'
                    : formProtocol === 'DNSCrypt'
                    ? 'sdns://...'
                    : '9.9.9.9'
                }
                className="w-full px-3 py-1.5 rounded-lg text-sm font-mono border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-[var(--sw-ink)] mb-1">Notes (optional)</label>
              <input
                type="text"
                value={formDesc}
                onChange={(e) => setFormDesc(e.target.value)}
                placeholder="Personal encrypted resolver"
                className="w-full px-3 py-1.5 rounded-lg text-sm border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
              />
            </div>

            {previewTest && (
              <InlineBanner
                tone={previewTest.ok ? 'success' : 'error'}
                message={
                  previewTest.ok
                    ? `Test succeeded · simulated round-trip ${previewTest.latencyMs} ms`
                    : previewTest.error ?? 'Upstream test failed.'
                }
              />
            )}

            <div className="flex items-center gap-2 pt-1">
              <button
                type="button"
                onClick={async () => {
                  setTestingUid('__form');
                  const r = await sieveWireBridge.dns.testUpstream({
                    uid: '__form',
                    name: formName || 'Preview',
                    protocol: formProtocol,
                    address: formAddress,
                    description: '',
                    features: [],
                  });
                  setTestResults((p) => ({ ...p, __form: r }));
                  setTestingUid(null);
                }}
                disabled={testingUid === '__form'}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] cursor-pointer"
              >
                <Activity className="w-3.5 h-3.5" />
                {testingUid === '__form' ? 'Testing...' : 'Test Upstream'}
              </button>
              <button
                type="button"
                onClick={() => void handleSaveServer()}
                className="px-3.5 py-1.5 rounded-lg text-xs font-medium bg-[var(--sw-accent)] text-white cursor-pointer"
              >
                Save Server
              </button>
            </div>
          </div>
        </SectionCard>
      </div>
    );
  }

  // --- DNS SERVER DETAILS ---
  if (route === RouteName.ProtectionDnsServerDetails) {
    const server =
      providers.find((p) => p.uid === selectedDnsUid) ?? dns.selectedDnsServer;
    const test = testResults[server.uid];

    return (
      <div className="space-y-5">
        <PageHeader
          title={server.name}
          subtitle={server.description}
          actions={
            <>
              <button
                type="button"
                onClick={() => navigate(RouteName.ProtectionDnsServer)}
                className="px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] cursor-pointer"
              >
                All Servers
              </button>
              <button
                type="button"
                onClick={() => void handleTest(server)}
                disabled={testingUid === server.uid}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-[var(--sw-accent)] text-white cursor-pointer"
              >
                <Activity className="w-3.5 h-3.5" />
                {testingUid === server.uid ? 'Testing...' : 'Test Latency'}
              </button>
            </>
          }
        />

        {banner && <InlineBanner tone={banner.tone} message={banner.msg} onDismiss={() => setBanner(null)} />}

        <SectionCard title="Endpoint Details">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
            <div>
              <div className="text-[var(--sw-ink-muted)]">Protocol</div>
              <div className="font-mono font-semibold text-[var(--sw-ink)] mt-0.5">{server.protocol}</div>
            </div>
            <div>
              <div className="text-[var(--sw-ink-muted)]">Address</div>
              <div className="font-mono text-[var(--sw-ink)] mt-0.5 break-all">
                {server.address || 'Interface DHCP DNS'}
              </div>
            </div>
            <div>
              <div className="text-[var(--sw-ink-muted)]">Latency</div>
              <div className="font-mono text-[var(--sw-ink)] mt-0.5 tabular-nums">
                {test ? (test.ok ? `${test.latencyMs} ms` : 'Failed') : server.latencyMs ? `${server.latencyMs} ms (est.)` : 'Untested'}
              </div>
            </div>
            <div>
              <div className="text-[var(--sw-ink-muted)]">Capabilities</div>
              <div className="text-[var(--sw-ink)] mt-0.5">{server.features.join(' · ') || 'Standard'}</div>
            </div>
          </div>
        </SectionCard>
      </div>
    );
  }

  // --- DNS SERVER SELECTION ---
  if (route === RouteName.ProtectionDnsServer) {
    return (
      <div className="space-y-5">
        <PageHeader
          title="DNS Server Selection"
          subtitle="Pick a verified public encrypted resolver or add your own DoH/DoT/DoQ/DNSCrypt/sdns:// upstream."
          actions={
            <button
              type="button"
              onClick={() => {
                setSelectedDnsUid(null);
                navigate(RouteName.ProtectionEditDnsServer);
              }}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-[var(--sw-accent)] text-white cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" />
              Add Custom Server
            </button>
          }
        />

        {banner && <InlineBanner tone={banner.tone} message={banner.msg} onDismiss={() => setBanner(null)} />}

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
          {providers.map((server) => {
            const active = dns.selectedDnsServer.uid === server.uid;
            const res = testResults[server.uid];
            return (
              <div
                key={server.uid}
                className={`rounded-xl border p-4 transition-colors ${
                  active
                    ? 'border-[var(--sw-accent)] bg-[var(--sw-accent)]/6'
                    : 'border-[var(--sw-border)] bg-[var(--sw-surface)]'
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <h3 className="text-sm font-semibold text-[var(--sw-ink)] truncate">{server.name}</h3>
                      <span className="text-[10px] font-mono px-1.5 py-0.5 rounded border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink-muted)]">
                        {server.protocol}
                      </span>
                    </div>
                    <div className="text-xs font-mono text-[var(--sw-ink-muted)] truncate mt-0.5">
                      {server.address || 'Active adapter DNS'}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() =>
                      void sieveWireBridge.dns.selectServer(server.uid).then((r) =>
                        showResult(r, `Active DNS switched to ${server.name}.`)
                      )
                    }
                    className={`px-2.5 py-1 rounded-lg text-xs font-medium shrink-0 cursor-pointer ${
                      active
                        ? 'bg-[var(--sw-accent)] text-white'
                        : 'border border-[var(--sw-border)] text-[var(--sw-ink)] hover:bg-[var(--sw-surface-muted)]'
                    }`}
                  >
                    {active ? 'Selected' : 'Select'}
                  </button>
                </div>

                <p className="text-xs text-[var(--sw-ink-muted)] mt-2 leading-relaxed">{server.description}</p>

                <div className="flex items-center justify-between gap-2 mt-3 pt-2.5 border-t border-[var(--sw-border-subtle)] text-xs">
                  <div className="flex items-center gap-2 text-[var(--sw-ink-muted)] tabular-nums">
                    {res ? (
                      res.ok ? (
                        <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400">
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          {res.latencyMs} ms
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-red-500">
                          <XCircle className="w-3.5 h-3.5" />
                          Failed
                        </span>
                      )
                    ) : server.latencyMs ? (
                      <span>~{server.latencyMs} ms</span>
                    ) : null}
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => void handleTest(server)}
                      disabled={testingUid === server.uid}
                      className="text-[var(--sw-ink-muted)] hover:text-[var(--sw-ink)] cursor-pointer"
                    >
                      {testingUid === server.uid ? 'Testing...' : 'Test'}
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setSelectedDnsUid(server.uid);
                        navigate(RouteName.ProtectionDnsServerDetails);
                      }}
                      className="text-[var(--sw-accent)] hover:underline cursor-pointer"
                    >
                      Details
                    </button>
                    {server.isCustom && (
                      <>
                        <button
                          type="button"
                          onClick={() => {
                            setSelectedDnsUid(server.uid);
                            navigate(RouteName.ProtectionEditDnsServer);
                          }}
                          className="text-[var(--sw-ink-muted)] hover:text-[var(--sw-ink)] cursor-pointer"
                          aria-label="Edit server"
                        >
                          <Edit3 className="w-3.5 h-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() => void sieveWireBridge.dns.deleteServer(server.uid)}
                          className="text-[var(--sw-ink-muted)] hover:text-red-500 cursor-pointer"
                          aria-label="Delete server"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </>
                    )}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </div>
    );
  }

  // --- DNS PROTECTION OVERVIEW ---
  return (
    <div className="space-y-5">
      <PageHeader
        title="DNS Protection"
        subtitle="Encrypted DNS proxy, optimistic cache, fallback/bootstrap rules, and WFP leak firewall."
        actions={
          <>
            <button
              type="button"
              onClick={() => navigate(RouteName.ProtectionDnsServer)}
              className="px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] cursor-pointer"
            >
              Change Server
            </button>
            <button
              type="button"
              onClick={() => navigate(RouteName.ProtectionDnsFilters)}
              className="px-3 py-1.5 rounded-lg text-xs font-medium bg-[var(--sw-accent)] text-white cursor-pointer"
            >
              DNS Blocklists
            </button>
          </>
        }
      />

      {banner && <InlineBanner tone={banner.tone} message={banner.msg} onDismiss={() => setBanner(null)} />}

      <SectionCard>
        <SettingRow
          title="Enable DNS Protection"
          description={`Active upstream: ${dns.selectedDnsServer.name} (${dns.selectedDnsServer.protocol})`}
          control={
            <Switch
              checked={dns.isEnabled}
              onChange={(v) => void sieveWireBridge.dns.setSettings({ isEnabled: v })}
            />
          }
        />
        <SettingRow
          title="WFP DNS Leak Firewall"
          description="Blocks rogue port 53/853 bypasses using user-mode fwpuclnt.dll — no .sys kernel driver required."
          meta={
            <span className="inline-flex items-center gap-1.5 text-[11px] text-emerald-700 dark:text-emerald-400">
              <Shield className="w-3.5 h-3.5" />
              User-mode Windows Filtering Platform policy
            </span>
          }
          control={
            <Switch
              checked={dns.wfpLeakFirewall}
              onChange={(v) => void sieveWireBridge.dns.setSettings({ wfpLeakFirewall: v })}
            />
          }
        />
        <SettingRow
          title="Optimistic cache"
          description="Serves expired entries immediately while refreshing asynchronously in the background."
          control={
            <Switch
              checked={dns.optimisticCache}
              onChange={(v) => void sieveWireBridge.dns.setSettings({ optimisticCache: v })}
            />
          }
        />
        <SettingRow
          title="Parallel upstream queries"
          description="Queries configured upstreams concurrently and returns the fastest answer."
          control={
            <Switch
              checked={dns.parallelUpstreamQueries}
              onChange={(v) => void sieveWireBridge.dns.setSettings({ parallelUpstreamQueries: v })}
            />
          }
        />
        <SettingRow
          title="Enable DNS64"
          description="Synthesizes AAAA records for IPv6-only networks."
          control={
            <Switch
              checked={dns.enableDns64}
              onChange={(v) => void sieveWireBridge.dns.setSettings({ enableDns64: v })}
            />
          }
        />
        <SettingRow
          title="Strip SVCB/HTTPS ECH & h3 ALPN"
          description="Removes Encrypted ClientHello parameters and HTTP/3 hints from DNS answers when needed for inspection."
          control={
            <div className="flex items-center gap-4 text-xs text-[var(--sw-ink-muted)]">
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <span>ECH</span>
                <Switch
                  checked={dns.stripEch}
                  onChange={(v) => void sieveWireBridge.dns.setSettings({ stripEch: v })}
                />
              </label>
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <span>h3</span>
                <Switch
                  checked={dns.stripH3Alpn}
                  onChange={(v) => void sieveWireBridge.dns.setSettings({ stripH3Alpn: v })}
                />
              </label>
            </div>
          }
        />
      </SectionCard>

      <SectionCard
        title="Blocking Mode"
        description="Configure DNS response type separately for Adblock-syntax rules and Hosts-syntax rules."
      >
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs font-medium text-[var(--sw-ink)] mb-1">Adblock-style rules</label>
            <select
              value={dns.adblockBlockingMode}
              onChange={(e) =>
                void sieveWireBridge.dns.setSettings({
                  adblockBlockingMode: Number(e.target.value) as DnsBlockingMode,
                })
              }
              className="w-full px-3 py-1.5 rounded-lg text-sm border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
            >
              {BLOCKING_MODES.map((m) => (
                <option key={m.value} value={m.value}>
                  {m.label}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-xs font-medium text-[var(--sw-ink)] mb-1">Hosts-style rules</label>
            <select
              value={dns.hostsBlockingMode}
              onChange={(e) =>
                void sieveWireBridge.dns.setSettings({
                  hostsBlockingMode: Number(e.target.value) as DnsBlockingMode,
                })
              }
              className="w-full px-3 py-1.5 rounded-lg text-sm border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
            >
              {BLOCKING_MODES.map((m) => (
                <option key={m.value} value={m.value}>
                  {m.label}
                </option>
              ))}
            </select>
          </div>
        </div>

        {(dns.adblockBlockingMode === DnsBlockingMode.CustomIp ||
          dns.hostsBlockingMode === DnsBlockingMode.CustomIp) && (
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 mt-4 pt-3 border-t border-[var(--sw-border-subtle)]">
            <div>
              <label className="block text-xs font-medium text-[var(--sw-ink)] mb-1">Custom IPv4</label>
              <input
                type="text"
                value={customIpv4}
                onChange={(e) => setCustomIpv4(e.target.value)}
                placeholder="0.0.0.0"
                className="w-full px-3 py-1.5 rounded-lg text-xs font-mono border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-[var(--sw-ink)] mb-1">Custom IPv6</label>
              <input
                type="text"
                value={customIpv6}
                onChange={(e) => setCustomIpv6(e.target.value)}
                placeholder="::"
                className="w-full px-3 py-1.5 rounded-lg text-xs font-mono border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
              />
            </div>
            <div className="sm:col-span-2">
              <button
                type="button"
                onClick={() =>
                  void sieveWireBridge.dns
                    .setSettings({ customBlockingIpv4: customIpv4.trim(), customBlockingIpv6: customIpv6.trim() })
                    .then((r) => showResult(r, 'Custom blocking IP addresses saved.'))
                }
                className="px-3 py-1.5 rounded-lg text-xs font-medium bg-[var(--sw-accent)] text-white cursor-pointer"
              >
                Save Custom IPs
              </button>
            </div>
          </div>
        )}
      </SectionCard>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <DomainListEditor
          title="Fallback Domains"
          description="Allowed characters: a-z A-Z 0-9 _ - . and non-trailing *."
          placeholder="home.arpa"
          domains={dns.fallbackDomains}
          validate={isValidFallbackDomain}
          exportFilename="sievewire-fallback-domains.txt"
          onSave={async (next) => {
            const res = await sieveWireBridge.dns.setSettings({ fallbackDomains: next });
            showResult(res);
          }}
        />
        <DomainListEditor
          title="Custom Bootstrap IPs"
          description="Plain IPv4/IPv6 resolvers used to resolve DoH/DoT/DoQ hostnames."
          placeholder="1.1.1.1"
          domains={dns.bootstrapIps}
          validate={(v) => ({
            valid: v.trim().length > 0 && isValidIpAddress(v),
            error: 'Enter a valid IPv4 or IPv6 address.',
          })}
          exportFilename="sievewire-bootstrap-ips.txt"
          onSave={async (next) => {
            const res = await sieveWireBridge.dns.setSettings({ bootstrapIps: next });
            showResult(res);
          }}
        />
      </div>

      <SectionCard title="DNS Lists & Rules">
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => navigate(RouteName.ProtectionDnsAllowlist)}
            className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] cursor-pointer"
          >
            DNS Allowlist ({dns.dnsAllowlist.length})
            <ArrowRight className="w-3 h-3" />
          </button>
          <button
            type="button"
            onClick={() => navigate(RouteName.ProtectionDnsBlocklist)}
            className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] cursor-pointer"
          >
            DNS Blocklist ({dns.dnsBlocklist.length})
            <ArrowRight className="w-3 h-3" />
          </button>
          <button
            type="button"
            onClick={() => navigate(RouteName.ProtectionDnsUserRules)}
            className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] cursor-pointer"
          >
            DNS User Rules ({settings.userRulesDns.length})
            <ArrowRight className="w-3 h-3" />
          </button>
        </div>
      </SectionCard>
    </div>
  );
}

import { useEffect, useState } from 'react';
import { Lock, Power, Save, Shield, Upload } from 'lucide-react';
import { AntiDpiSplitStrategy, RouteName, sieveWireBridge } from '../../contracts';
import { useAppStore } from '../../store/useAppStore';
import { formatBytesCompact, parseWireGuardConf } from '../../utils/validators';
import {
  DomainListEditor,
  InlineBanner,
  PageHeader,
  SectionCard,
  SettingRow,
  Switch,
} from '../shared/Controls';

const SPLIT_STRATEGIES: { value: AntiDpiSplitStrategy; code: string; label: string; desc: string }[] = [
  { value: AntiDpiSplitStrategy.TcpFixed, code: 'TCP_FIXED', label: 'TCP Fixed', desc: 'Splits initial TCP segment at fixed byte offset.' },
  { value: AntiDpiSplitStrategy.TlsFixed, code: 'FIXED', label: 'TLS Fixed', desc: 'Splits TLS ClientHello record at fixed byte offset.' },
  { value: AntiDpiSplitStrategy.SniStart, code: 'SNI_START', label: 'SNI Start', desc: 'Splits immediately before the SNI hostname.' },
  { value: AntiDpiSplitStrategy.SniEnd, code: 'SNI_END', label: 'SNI End', desc: 'Splits immediately after the SNI hostname.' },
  { value: AntiDpiSplitStrategy.SniMiddle, code: 'SNI_MIDDLE', label: 'SNI Middle', desc: 'Cuts directly through the middle of the SNI field.' },
  { value: AntiDpiSplitStrategy.SniRandom, code: 'SNI_RANDOM', label: 'SNI Random', desc: 'Picks a randomized split offset inside SNI per flow.' },
];

export function AntiDpiAndTunnelView({ route }: { route: RouteName }) {
  const settings = useAppStore((s) => s.settings);
  const [banner, setBanner] = useState<{ tone: 'error' | 'success' | 'info' | 'warning'; msg: string } | null>(null);

  const dpi = settings?.protectionSettings.stealthModeSettings.antiDpiConfiguration;
  const wg = settings?.wireGuardSettings;

  const [tlsFrag, setTlsFrag] = useState(String(dpi?.clientHelloSplitFragmentSize ?? 1));
  const [fragDelay, setFragDelay] = useState(String(dpi?.fragmentDelayMs ?? 0));
  const [httpFrag, setHttpFrag] = useState(String(dpi?.httpSplitFragmentSize ?? 1));

  const [confDraft, setConfDraft] = useState(wg?.rawConf ?? '');
  const [confValidation, setConfValidation] = useState<string[]>([]);

  useEffect(() => {
    if (!dpi) return;
    setTlsFrag(String(dpi.clientHelloSplitFragmentSize));
    setFragDelay(String(dpi.fragmentDelayMs));
    setHttpFrag(String(dpi.httpSplitFragmentSize));
  }, [dpi?.clientHelloSplitFragmentSize, dpi?.fragmentDelayMs, dpi?.httpSplitFragmentSize]);

  useEffect(() => {
    if (!wg) return;
    setConfDraft(wg.rawConf);
  }, [wg?.rawConf]);

  if (!settings || !dpi || !wg) return null;

  // --- WIREGUARD TUNNEL ---
  if (route === RouteName.ProtectionTunnel) {
    const handleImportConf = async () => {
      const parsed = parseWireGuardConf(confDraft);
      if (!parsed.valid) {
        setConfValidation(parsed.errors);
        setBanner({ tone: 'error', msg: 'Fix WireGuard configuration errors before importing.' });
        return;
      }
      setConfValidation([]);
      const res = await sieveWireBridge.wireGuard.importConf(confDraft);
      if (res.errorCode !== 0) {
        setBanner({ tone: 'error', msg: res.errorDescription });
      } else {
        setBanner({
          tone: 'success',
          msg: `WireGuard profile imported (${parsed.peerCount} ${
            parsed.peerCount === 1 ? 'peer' : 'peers'
          }). PrivateKey is stored securely and never echoed in plaintext summaries.`,
        });
      }
    };

    const handleToggleTunnel = async () => {
      const res = await sieveWireBridge.wireGuard.toggleEnabled(!wg.enabled);
      if (res.errorCode !== 0) {
        setBanner({ tone: 'error', msg: res.errorDescription });
      } else {
        setBanner({
          tone: wg.enabled ? 'info' : 'success',
          msg: wg.enabled ? 'WireGuard tunnel disconnected.' : 'WireGuard tunnel connected (simulated handshake).',
        });
      }
    };

    return (
      <div className="space-y-5">
        <PageHeader
          title="WireGuard Tunnel"
          subtitle="Optional bring-your-own-config WireGuard client running in user space."
          actions={
            <button
              type="button"
              onClick={() => void handleToggleTunnel()}
              className={`inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg text-xs font-medium text-white cursor-pointer ${
                wg.enabled ? 'bg-red-600 hover:bg-red-700' : 'bg-[var(--sw-accent)] hover:opacity-90'
              }`}
            >
              <Power className="w-3.5 h-3.5" />
              {wg.enabled ? 'Disconnect' : 'Connect Tunnel'}
            </button>
          }
        />

        <InlineBanner
          tone="info"
          message="Uses boringtun sharing the single Wintun adapter — no second driver, zero SieveWire-operated servers."
        />

        {banner && <InlineBanner tone={banner.tone} message={banner.msg} onDismiss={() => setBanner(null)} />}

        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
          <div className="rounded-xl border border-[var(--sw-border)] bg-[var(--sw-surface)] p-3.5">
            <div className="text-[11px] text-[var(--sw-ink-muted)]">Tunnel State</div>
            <div className="text-base font-semibold text-[var(--sw-ink)] mt-1">
              {wg.enabled ? 'Connected' : 'Disconnected'}
            </div>
          </div>
          <div className="rounded-xl border border-[var(--sw-border)] bg-[var(--sw-surface)] p-3.5">
            <div className="text-[11px] text-[var(--sw-ink-muted)]">Latest Handshake</div>
            <div className="text-base font-semibold text-[var(--sw-ink)] mt-1 tabular-nums">
              {wg.lastHandshakeAt
                ? new Date(wg.lastHandshakeAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
                : 'Never'}
            </div>
          </div>
          <div className="rounded-xl border border-[var(--sw-border)] bg-[var(--sw-surface)] p-3.5">
            <div className="text-[11px] text-[var(--sw-ink-muted)]">Received (RX)</div>
            <div className="text-base font-semibold text-[var(--sw-ink)] mt-1 tabular-nums">
              {formatBytesCompact(wg.rxBytes)}
            </div>
          </div>
          <div className="rounded-xl border border-[var(--sw-border)] bg-[var(--sw-surface)] p-3.5">
            <div className="text-[11px] text-[var(--sw-ink-muted)]">Sent (TX)</div>
            <div className="text-base font-semibold text-[var(--sw-ink)] mt-1 tabular-nums">
              {formatBytesCompact(wg.txBytes)}
            </div>
          </div>
        </div>

        <SectionCard title="Active Profile Summary" description="Sensitive cryptographic material is masked.">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3 text-xs">
            <div className="p-2.5 rounded-lg bg-[var(--sw-canvas)] border border-[var(--sw-border-subtle)]">
              <div className="text-[var(--sw-ink-muted)]">Interface / Key</div>
              <div className="font-mono text-[var(--sw-ink)] mt-0.5 flex items-center gap-1.5">
                <Lock className="w-3 h-3 text-emerald-500" />
                {wg.hasPrivateKey ? 'Configured (hidden)' : 'Missing PrivateKey'}
              </div>
            </div>
            <div className="p-2.5 rounded-lg bg-[var(--sw-canvas)] border border-[var(--sw-border-subtle)]">
              <div className="text-[var(--sw-ink-muted)]">Endpoint</div>
              <div className="font-mono text-[var(--sw-ink)] mt-0.5 truncate">{wg.endpoint}</div>
            </div>
            <div className="p-2.5 rounded-lg bg-[var(--sw-canvas)] border border-[var(--sw-border-subtle)]">
              <div className="text-[var(--sw-ink-muted)]">Address</div>
              <div className="font-mono text-[var(--sw-ink)] mt-0.5 truncate">{wg.address}</div>
            </div>
            <div className="p-2.5 rounded-lg bg-[var(--sw-canvas)] border border-[var(--sw-border-subtle)]">
              <div className="text-[var(--sw-ink-muted)]">AllowedIPs</div>
              <div className="font-mono text-[var(--sw-ink)] mt-0.5 truncate">{wg.allowedIps}</div>
            </div>
            <div className="p-2.5 rounded-lg bg-[var(--sw-canvas)] border border-[var(--sw-border-subtle)]">
              <div className="text-[var(--sw-ink-muted)]">MTU</div>
              <div className="font-mono text-[var(--sw-ink)] mt-0.5 tabular-nums">{wg.mtu}</div>
            </div>
            <div className="p-2.5 rounded-lg bg-[var(--sw-canvas)] border border-[var(--sw-border-subtle)]">
              <div className="text-[var(--sw-ink-muted)]">Persistent Keepalive</div>
              <div className="font-mono text-[var(--sw-ink)] mt-0.5 tabular-nums">{wg.persistentKeepalive}s</div>
            </div>
          </div>
        </SectionCard>

        <SectionCard
          title="BYO WireGuard .conf Import"
          description="Paste a standard wg-quick configuration file containing [Interface] and [Peer] sections."
          actions={
            <label className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] hover:bg-[var(--sw-surface-muted)] cursor-pointer">
              <Upload className="w-3.5 h-3.5" />
              Load .conf
              <input
                type="file"
                accept=".conf,.ini,.txt"
                className="hidden"
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  if (file) {
                    void file.text().then((txt) => setConfDraft(txt));
                  }
                  e.target.value = '';
                }}
              />
            </label>
          }
        >
          <div className="space-y-3">
            <textarea
              value={confDraft}
              onChange={(e) => setConfDraft(e.target.value)}
              rows={9}
              spellCheck={false}
              className="w-full p-3 rounded-lg text-xs font-mono border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)] focus:outline-none focus:ring-1 focus:ring-[var(--sw-accent)]"
            />
            {confValidation.length > 0 && (
              <InlineBanner tone="error" title="Validation failed" message={confValidation.join(' · ')} />
            )}
            <button
              type="button"
              onClick={() => void handleImportConf()}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg text-xs font-medium bg-[var(--sw-accent)] text-white cursor-pointer"
            >
              <Save className="w-3.5 h-3.5" />
              Validate & Import Profile
            </button>
          </div>
        </SectionCard>

        <SectionCard title="Tunnel Security Controls">
          <SettingRow
            title="Kill-switch"
            description="Blocks non-LAN outbound traffic if the WireGuard peer stops responding."
            control={
              <Switch
                checked={wg.killSwitch}
                onChange={(v) => void sieveWireBridge.wireGuard.setConfig({ killSwitch: v })}
              />
            }
          />
          <SettingRow
            title="DNS through tunnel"
            description="Routes upstream DoH/DoT/DoQ queries inside the WireGuard interface."
            control={
              <Switch
                checked={wg.dnsThroughTunnel}
                onChange={(v) => void sieveWireBridge.wireGuard.setConfig({ dnsThroughTunnel: v })}
              />
            }
          />
        </SectionCard>

        <DomainListEditor
          title="Split-Tunnel Excluded CIDRs"
          description="IP ranges bypassing the WireGuard tunnel (LAN subnets stay reachable)."
          placeholder="192.168.1.0/24"
          domains={wg.excludedCidrs}
          exportFilename="sievewire-wg-excluded-cidrs.txt"
          onSave={async (next) => {
            await sieveWireBridge.wireGuard.setConfig({ excludedCidrs: next });
          }}
        />
      </div>
    );
  }

  // --- ANTI-DPI ---
  const saveDpi = async (patch: Parameters<typeof sieveWireBridge.antiDpi.setConfig>[0], msg?: string) => {
    const res = await sieveWireBridge.antiDpi.setConfig(patch);
    if (res.errorCode !== 0) setBanner({ tone: 'error', msg: res.errorDescription });
    else if (msg) setBanner({ tone: 'success', msg });
  };

  return (
    <div className="space-y-5">
      <PageHeader
        title="Anti-DPI"
        subtitle="TLS ClientHello splitting, HTTP header framing, and packet padding controls."
      />

      {banner && <InlineBanner tone={banner.tone} message={banner.msg} onDismiss={() => setBanner(null)} />}

      <SectionCard>
        <SettingRow
          title="Enable Anti-DPI protection"
          description="Applies packet fragmentation and framing strategies to evade Deep Packet Inspection."
          meta={
            <span className="inline-flex items-center gap-1.5 text-[11px] text-[var(--sw-ink-muted)]">
              <Shield className="w-3.5 h-3.5" />
              Pure user-space stream shaping
            </span>
          }
          control={
            <Switch
              checked={dpi.enabled}
              onChange={(v) => void saveDpi({ enabled: v })}
            />
          }
        />
      </SectionCard>

      <SectionCard
        title="TLS ClientHello Split"
        description="Choose one of the 6 ClientHello split strategies, fragment byte size, and inter-fragment delay."
      >
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5 mb-4">
          {SPLIT_STRATEGIES.map((s) => {
            const active = dpi.clientHelloSplitStrategy === s.value;
            return (
              <button
                key={s.code}
                type="button"
                disabled={!dpi.enabled}
                onClick={() => void saveDpi({ clientHelloSplitStrategy: s.value }, `Strategy set to ${s.code}.`)}
                className={`text-start p-3 rounded-lg border transition-colors cursor-pointer disabled:opacity-50 ${
                  active
                    ? 'border-[var(--sw-accent)] bg-[var(--sw-accent)]/8'
                    : 'border-[var(--sw-border)] bg-[var(--sw-canvas)] hover:bg-[var(--sw-surface-muted)]'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-[var(--sw-ink)]">{s.label}</span>
                  <span className="text-[10px] font-mono text-[var(--sw-ink-muted)]">{s.code}</span>
                </div>
                <div className="text-[11px] text-[var(--sw-ink-muted)] mt-1 leading-snug">{s.desc}</div>
              </button>
            );
          })}
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-3 border-t border-[var(--sw-border-subtle)]">
          <div>
            <label className="block text-xs font-medium text-[var(--sw-ink)] mb-1">
              Fragment size (bytes)
            </label>
            <div className="flex gap-2">
              <input
                type="number"
                min={1}
                value={tlsFrag}
                onChange={(e) => setTlsFrag(e.target.value)}
                className="flex-1 px-3 py-1.5 rounded-lg text-sm font-mono border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
              />
              <button
                type="button"
                onClick={() =>
                  void saveDpi(
                    { clientHelloSplitFragmentSize: Math.max(1, Number(tlsFrag) || 1) },
                    'TLS fragment size updated.'
                  )
                }
                className="px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] cursor-pointer"
              >
                Save
              </button>
            </div>
          </div>
          <div>
            <label className="block text-xs font-medium text-[var(--sw-ink)] mb-1">
              Split delay (ms, 0–5000)
            </label>
            <div className="flex gap-2">
              <input
                type="number"
                min={0}
                max={5000}
                value={fragDelay}
                onChange={(e) => setFragDelay(e.target.value)}
                className="flex-1 px-3 py-1.5 rounded-lg text-sm font-mono border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
              />
              <button
                type="button"
                onClick={() =>
                  void saveDpi({ fragmentDelayMs: Number(fragDelay) }, 'Fragment delay updated.')
                }
                className="px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] cursor-pointer"
              >
                Save
              </button>
            </div>
          </div>
        </div>
      </SectionCard>

      <SectionCard title="HTTP Split & First-Packet Padding">
        <SettingRow
          title="HTTP split size (bytes)"
          description="Splits outbound plaintext HTTP requests across segments."
          control={
            <div className="flex items-center gap-2">
              <input
                type="number"
                min={1}
                value={httpFrag}
                onChange={(e) => setHttpFrag(e.target.value)}
                className="w-24 px-2.5 py-1 rounded-lg text-xs font-mono border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
              />
              <button
                type="button"
                onClick={() =>
                  void saveDpi(
                    { httpSplitFragmentSize: Math.max(1, Number(httpFrag) || 1) },
                    'HTTP split size updated.'
                  )
                }
                className="px-2.5 py-1 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] cursor-pointer"
              >
                Save
              </button>
            </div>
          }
        />
        <SettingRow
          title="HTTP space juggling"
          description="Varies whitespace around HTTP Host header values."
          control={
            <Switch
              checked={dpi.httpSpaceJuggling}
              disabled={!dpi.enabled}
              onChange={(v) => void saveDpi({ httpSpaceJuggling: v })}
            />
          }
        />
        <SettingRow
          title="Increase first-packet size (Cookie padding)"
          description="Pads the initial outbound packet to confuse DPI length heuristics."
          control={
            <Switch
              checked={dpi.cookiePaddingEnabled}
              disabled={!dpi.enabled}
              onChange={(v) => void saveDpi({ cookiePaddingEnabled: v })}
            />
          }
        />
        <SettingRow
          title="Downgrade HTTP/3 (QUIC)"
          description="Forces fallback to HTTP/2 over TCP where ClientHello splitting applies cleanly."
          control={
            <Switch
              checked={dpi.downgradeHttp3}
              disabled={!dpi.enabled}
              onChange={(v) => void saveDpi({ downgradeHttp3: v })}
            />
          }
        />
      </SectionCard>
    </div>
  );
}

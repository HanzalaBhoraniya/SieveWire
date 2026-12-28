import { useEffect, useState } from 'react';
import { RotateCcw, Save } from 'lucide-react';
import { RouteName, TrackingSettingsLevel, sieveWireBridge } from '../../contracts';
import { useAppStore } from '../../store/useAppStore';
import { isValidHttpsUrl, isValidIpAddress } from '../../utils/validators';
import { InlineBanner, PageHeader, SectionCard, SettingRow, Switch } from '../shared/Controls';

const CLIENT_HINT_HEADERS = [
  'Sec-Ch-Ua',
  'Sec-Ch-Ua-Arch',
  'Sec-Ch-Ua-Bitness',
  'Sec-Ch-Ua-Form-Factor',
  'Sec-Ch-Ua-Full-Version',
  'Sec-Ch-Ua-Full-Version-List',
  'Sec-Ch-Ua-Mobile',
  'Sec-Ch-Ua-Model',
  'Sec-Ch-Ua-Platform',
  'Sec-Ch-Ua-Platform-Version',
];

export function TrackingStealthView({ route }: { route: RouteName }) {
  const settings = useAppStore((s) => s.settings);
  const navigate = useAppStore((s) => s.navigate);
  const [banner, setBanner] = useState<{ tone: 'error' | 'success' | 'info'; msg: string } | null>(null);

  const sm = settings?.protectionSettings.stealthModeSettings;

  const [customIp, setCustomIp] = useState(sm?.customIp ?? '');
  const [customUa, setCustomUa] = useState(sm?.customUserAgent ?? '');
  const [customReferer, setCustomReferer] = useState(sm?.hideRefererCustomUrl ?? '');
  const [firstPartyTtl, setFirstPartyTtl] = useState(String(sm?.blockFirstPartyCookiesMin ?? 4320));
  const [thirdPartyTtl, setThirdPartyTtl] = useState(String(sm?.blockThirdPartyCookiesMin ?? 180));

  useEffect(() => {
    if (!sm) return;
    setCustomIp(sm.customIp);
    setCustomUa(sm.customUserAgent);
    setCustomReferer(sm.hideRefererCustomUrl);
    setFirstPartyTtl(String(sm.blockFirstPartyCookiesMin));
    setThirdPartyTtl(String(sm.blockThirdPartyCookiesMin));
  }, [
    sm?.customIp,
    sm?.customUserAgent,
    sm?.hideRefererCustomUrl,
    sm?.blockFirstPartyCookiesMin,
    sm?.blockThirdPartyCookiesMin,
  ]);

  if (!settings || !sm) return null;

  const updateStealth = async (patch: Parameters<typeof sieveWireBridge.tracking.setSettings>[0], okMsg?: string) => {
    const res = await sieveWireBridge.tracking.setSettings({
      ...patch,
      level: patch.level ?? TrackingSettingsLevel.Custom,
    });
    if (res.errorCode !== 0) {
      setBanner({ tone: 'error', msg: res.errorDescription });
    } else if (okMsg) {
      setBanner({ tone: 'success', msg: okMsg });
    }
  };

  const handleSaveIp = async () => {
    if (!isValidIpAddress(customIp)) {
      setBanner({ tone: 'error', msg: 'Enter a valid IPv4 or IPv6 address, or leave blank.' });
      return;
    }
    await updateStealth({ customIp: customIp.trim() }, 'Custom IP header saved.');
  };

  const handleSaveReferer = async () => {
    if (customReferer.trim() && !isValidHttpsUrl(customReferer)) {
      setBanner({ tone: 'error', msg: 'Custom Referer must be a valid https:// URL or blank.' });
      return;
    }
    await updateStealth({ hideRefererCustomUrl: customReferer.trim() }, 'Custom Referer URL saved.');
  };

  const handleSaveTtl = async (scope: '1p' | '3p') => {
    const raw = scope === '1p' ? firstPartyTtl : thirdPartyTtl;
    const mins = Number(raw);
    if (!Number.isFinite(mins) || mins < 0 || !Number.isInteger(mins)) {
      setBanner({ tone: 'error', msg: 'Cookie TTL must be a whole number >= 0 minutes.' });
      return;
    }
    if (scope === '1p') {
      await updateStealth({ blockFirstPartyCookiesMin: mins }, '1st-party cookie TTL saved.');
    } else {
      await updateStealth({ blockThirdPartyCookiesMin: mins }, '3rd-party cookie TTL saved.');
    }
  };

  const presetLabel =
    sm.level === TrackingSettingsLevel.Standard
      ? 'Standard'
      : sm.level === TrackingSettingsLevel.High
      ? 'High'
      : 'Custom';

  const activeCount = [
    sm.blockTrackers,
    sm.stripUrl,
    sm.hideSearchQueries,
    sm.sendDoNotTrackHeader,
    sm.removeXClientDataHeader,
    sm.blockThirdPartyCookies,
    sm.blockFirstPartyCookies,
    sm.disableThirdPartyCache,
    sm.blockThirdPartyAuthorization,
    sm.removeReferrerFromThirdPartyRequests,
    sm.hideUserAgent,
    sm.hideIp,
    sm.blockWebRtc,
    sm.blockBrowserPushApi,
    sm.blockBrowserLocationApi,
    sm.blockBrowserFlash,
    sm.blockBrowserJava,
  ].filter(Boolean).length;

  return (
    <div className="space-y-5">
      <PageHeader
        title="Tracking Protection / Stealth Mode"
        subtitle={`All 15 AppliedStealthmodeOption guards · ${activeCount} active · Preset: ${presetLabel}`}
        actions={
          <>
            {route !== RouteName.ProtectionTrackingProtection && (
              <button
                type="button"
                onClick={() => navigate(RouteName.ProtectionTrackingProtection)}
                className="px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] cursor-pointer"
              >
                Overview
              </button>
            )}
            <button
              type="button"
              onClick={() =>
                void sieveWireBridge.tracking
                  .resetToLevel(
                    sm.level === TrackingSettingsLevel.High
                      ? TrackingSettingsLevel.High
                      : TrackingSettingsLevel.Standard
                  )
                  .then(() =>
                    setBanner({
                      tone: 'success',
                      msg: `Reset Stealth Mode to ${
                        sm.level === TrackingSettingsLevel.High ? 'High' : 'Standard'
                      } preset.`,
                    })
                  )
              }
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] bg-[var(--sw-surface)] text-[var(--sw-ink)] hover:bg-[var(--sw-surface-muted)] cursor-pointer"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              Reset to Preset
            </button>
          </>
        }
      />

      {banner && <InlineBanner tone={banner.tone} message={banner.msg} onDismiss={() => setBanner(null)} />}

      <SectionCard>
        <SettingRow
          title="Enable Stealth Mode"
          description="Master toggle for tracker list blocking, header stripping, cookie TTLs, and browser API guards."
          control={
            <Switch
              checked={sm.enabled}
              onChange={(v) => void sieveWireBridge.tracking.setSettings({ enabled: v })}
            />
          }
        />
        <div className="pt-3 mt-1">
          <div className="text-xs font-medium text-[var(--sw-ink-muted)] mb-2">Protection Preset</div>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
            {[
              {
                level: TrackingSettingsLevel.Standard,
                title: 'Standard',
                desc: 'Safe defaults: EasyPrivacy, DNT/GPC, X-Client-Data strip.',
              },
              {
                level: TrackingSettingsLevel.High,
                title: 'High',
                desc: 'Aggressive anti-fingerprinting, cookie TTL, WebRTC & API guards.',
              },
              {
                level: TrackingSettingsLevel.Custom,
                title: 'Custom',
                desc: 'Tailored mix of individual Stealth Mode options.',
              },
            ].map((p) => {
              const selected = sm.level === p.level;
              return (
                <button
                  key={p.title}
                  type="button"
                  onClick={() => {
                    if (p.level === TrackingSettingsLevel.Custom) {
                      void sieveWireBridge.tracking.setSettings({ level: TrackingSettingsLevel.Custom });
                    } else {
                      void sieveWireBridge.tracking.resetToLevel(p.level).then(() =>
                        setBanner({ tone: 'info', msg: `Applied ${p.title} privacy preset.` })
                      );
                    }
                  }}
                  className={`text-start p-3 rounded-lg border transition-colors cursor-pointer ${
                    selected
                      ? 'border-[var(--sw-accent)] bg-[var(--sw-accent)]/8'
                      : 'border-[var(--sw-border)] bg-[var(--sw-canvas)] hover:bg-[var(--sw-surface-muted)]'
                  }`}
                >
                  <div className="text-xs font-semibold text-[var(--sw-ink)]">{p.title}</div>
                  <div className="text-[11px] text-[var(--sw-ink-muted)] mt-0.5 leading-snug">{p.desc}</div>
                </button>
              );
            })}
          </div>
        </div>
      </SectionCard>

      {/* General */}
      <SectionCard title="General" description="Tracker URL stripping and privacy signaling headers.">
        <SettingRow
          title="Block trackers"
          description="Applies EasyPrivacy and tracker blocking rules."
          control={
            <Switch
              checked={sm.blockTrackers}
              disabled={!sm.enabled}
              onChange={(v) => void updateStealth({ blockTrackers: v })}
            />
          }
        />
        <SettingRow
          title="Strip tracking URL parameters"
          description="Removes known tracking query parameters (utm_*, fbclid, gclid)."
          control={
            <Switch
              checked={sm.stripUrl}
              disabled={!sm.enabled}
              onChange={(v) => void updateStealth({ stripUrl: v })}
            />
          }
        />
        <SettingRow
          title="Hide search queries"
          description="Strips search terms from outbound Referer headers."
          control={
            <Switch
              checked={sm.hideSearchQueries}
              disabled={!sm.enabled}
              onChange={(v) => void updateStealth({ hideSearchQueries: v })}
            />
          }
        />
        <SettingRow
          title="Send DNT: 1 & Sec-GPC: 1 headers"
          description="Signals Do-Not-Track and Global Privacy Control opt-out on HTTP requests."
          control={
            <Switch
              checked={sm.sendDoNotTrackHeader}
              disabled={!sm.enabled}
              onChange={(v) => void updateStealth({ sendDoNotTrackHeader: v })}
            />
          }
        />
      </SectionCard>

      {/* Tracking Methods */}
      <SectionCard title="Tracking Methods" description="Cookie TTL self-destruction, cache partitioning, and Authorization guards.">
        <SettingRow
          title="Self-destruct third-party cookies"
          description="Limits 3rd-party cookie lifetime in minutes (0 = delete immediately)."
          meta={
            <div className="flex items-center gap-2">
              <input
                type="number"
                min={0}
                value={thirdPartyTtl}
                onChange={(e) => setThirdPartyTtl(e.target.value)}
                className="w-28 px-2.5 py-1 rounded-lg text-xs font-mono border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
              />
              <span className="text-xs text-[var(--sw-ink-muted)]">min</span>
              <button
                type="button"
                onClick={() => void handleSaveTtl('3p')}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] hover:bg-[var(--sw-surface-muted)] cursor-pointer"
              >
                <Save className="w-3 h-3" />
                Save
              </button>
            </div>
          }
          control={
            <Switch
              checked={sm.blockThirdPartyCookies}
              disabled={!sm.enabled}
              onChange={(v) => void updateStealth({ blockThirdPartyCookies: v })}
            />
          }
        />
        <SettingRow
          title="Self-destruct first-party cookies"
          description="Limits 1st-party cookie lifetime in minutes (may sign out of websites)."
          meta={
            <div className="flex items-center gap-2">
              <input
                type="number"
                min={0}
                value={firstPartyTtl}
                onChange={(e) => setFirstPartyTtl(e.target.value)}
                className="w-28 px-2.5 py-1 rounded-lg text-xs font-mono border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
              />
              <span className="text-xs text-[var(--sw-ink-muted)]">min</span>
              <button
                type="button"
                onClick={() => void handleSaveTtl('1p')}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] hover:bg-[var(--sw-surface-muted)] cursor-pointer"
              >
                <Save className="w-3 h-3" />
                Save
              </button>
            </div>
          }
          control={
            <Switch
              checked={sm.blockFirstPartyCookies}
              disabled={!sm.enabled}
              onChange={(v) => void updateStealth({ blockFirstPartyCookies: v })}
            />
          }
        />
        <SettingRow
          title="Disable third-party cache (If-None-Match / ETag)"
          description="Prevents cross-site ETag supercookie tracking."
          control={
            <Switch
              checked={sm.disableThirdPartyCache}
              disabled={!sm.enabled}
              onChange={(v) => void updateStealth({ disableThirdPartyCache: v })}
            />
          }
        />
        <SettingRow
          title="Block third-party Authorization header"
          description="Drops Authorization headers sent to cross-origin tracking endpoints."
          control={
            <Switch
              checked={sm.blockThirdPartyAuthorization}
              disabled={!sm.enabled}
              onChange={(v) => void updateStealth({ blockThirdPartyAuthorization: v })}
            />
          }
        />
      </SectionCard>

      {/* Browser API */}
      <SectionCard title="Browser API" description="Hardens browser APIs commonly used for IP leaks and fingerprinting.">
        <SettingRow
          title="Block WebRTC IP leak"
          description="Prevents STUN/TURN from disclosing real local or public IP addresses."
          control={
            <Switch
              checked={sm.blockWebRtc}
              disabled={!sm.enabled}
              onChange={(v) => void updateStealth({ blockWebRtc: v })}
            />
          }
        />
        <SettingRow
          title="Block Push API"
          description="Denies browser background push notification subscriptions."
          control={
            <Switch
              checked={sm.blockBrowserPushApi}
              disabled={!sm.enabled}
              onChange={(v) => void updateStealth({ blockBrowserPushApi: v })}
            />
          }
        />
        <SettingRow
          title="Block Location API"
          description="Blocks navigator.geolocation lookups by scripts."
          control={
            <Switch
              checked={sm.blockBrowserLocationApi}
              disabled={!sm.enabled}
              onChange={(v) => void updateStealth({ blockBrowserLocationApi: v })}
            />
          }
        />
        <SettingRow
          title="Block Flash"
          description="Blocks legacy Flash plugin object embeds."
          control={
            <Switch
              checked={sm.blockBrowserFlash}
              disabled={!sm.enabled}
              onChange={(v) => void updateStealth({ blockBrowserFlash: v })}
            />
          }
        />
        <SettingRow
          title="Block Java"
          description="Blocks legacy Java applet embeds."
          control={
            <Switch
              checked={sm.blockBrowserJava}
              disabled={!sm.enabled}
              onChange={(v) => void updateStealth({ blockBrowserJava: v })}
            />
          }
        />
      </SectionCard>

      {/* Miscellaneous */}
      <SectionCard title="Miscellaneous" description="Identity headers, Referer rewriting, and Client Hint synchronization.">
        <SettingRow
          title="Hide IP address (X-Forwarded-For / X-Real-Ip)"
          description="Optional custom IP header value — defaults to blank (IPv4/IPv6 validated)."
          meta={
            <div className="flex items-center gap-2 max-w-md">
              <input
                type="text"
                value={customIp}
                onChange={(e) => setCustomIp(e.target.value)}
                placeholder="Blank (default)"
                className="flex-1 px-2.5 py-1 rounded-lg text-xs font-mono border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
              />
              <button
                type="button"
                onClick={() => void handleSaveIp()}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] hover:bg-[var(--sw-surface-muted)] cursor-pointer"
              >
                <Save className="w-3 h-3" />
                Save
              </button>
            </div>
          }
          control={
            <Switch
              checked={sm.hideIp}
              disabled={!sm.enabled}
              onChange={(v) => void updateStealth({ hideIp: v })}
            />
          }
        />
        <SettingRow
          title="Hide User-Agent"
          description="Normalizes User-Agent and keeps all 10 Sec-Ch-Ua* Client Hint headers synchronized to avoid mismatch fingerprints."
          meta={
            <div className="space-y-2">
              <div className="flex items-center gap-2 max-w-lg">
                <input
                  type="text"
                  value={customUa}
                  onChange={(e) => setCustomUa(e.target.value)}
                  placeholder="Optional custom User-Agent string"
                  className="flex-1 px-2.5 py-1 rounded-lg text-xs font-mono border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
                />
                <button
                  type="button"
                  onClick={() =>
                    void updateStealth({ customUserAgent: customUa.trim() }, 'Custom User-Agent saved.')
                  }
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] hover:bg-[var(--sw-surface-muted)] cursor-pointer"
                >
                  <Save className="w-3 h-3" />
                  Save
                </button>
              </div>
              <div className="flex flex-wrap gap-1">
                {CLIENT_HINT_HEADERS.map((h) => (
                  <span
                    key={h}
                    className="px-1.5 py-0.5 rounded text-[10px] font-mono border border-[var(--sw-border-subtle)] bg-[var(--sw-canvas)] text-[var(--sw-ink-muted)]"
                  >
                    {h}
                  </span>
                ))}
              </div>
            </div>
          }
          control={
            <Switch
              checked={sm.hideUserAgent}
              disabled={!sm.enabled}
              onChange={(v) => void updateStealth({ hideUserAgent: v })}
            />
          }
        />
        <SettingRow
          title="Hide Referer from third parties"
          description="Strips or replaces cross-origin Referer header with an optional https:// URL."
          meta={
            <div className="flex items-center gap-2 max-w-md">
              <input
                type="url"
                value={customReferer}
                onChange={(e) => setCustomReferer(e.target.value)}
                placeholder="Optional https:// custom Referer URL"
                className="flex-1 px-2.5 py-1 rounded-lg text-xs font-mono border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
              />
              <button
                type="button"
                onClick={() => void handleSaveReferer()}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] hover:bg-[var(--sw-surface-muted)] cursor-pointer"
              >
                <Save className="w-3 h-3" />
                Save
              </button>
            </div>
          }
          control={
            <Switch
              checked={sm.removeReferrerFromThirdPartyRequests}
              disabled={!sm.enabled}
              onChange={(v) => void updateStealth({ removeReferrerFromThirdPartyRequests: v })}
            />
          }
        />
        <SettingRow
          title="Strip X-Client-Data header"
          description="Removes Chromium variation telemetry identifier header."
          control={
            <Switch
              checked={sm.removeXClientDataHeader}
              disabled={!sm.enabled}
              onChange={(v) => void updateStealth({ removeXClientDataHeader: v })}
            />
          }
        />
      </SectionCard>
    </div>
  );
}

import { useState } from 'react';
import {
  Ban,
  CheckCircle2,
  EyeOff,
  Lock,
  Puzzle,
  Shield,
  ShieldAlert,
  Sparkles,
  X,
} from 'lucide-react';
import { WizardRouteName, sieveWireBridge } from '../contracts';
import { useAppStore } from '../store/useAppStore';
import { Switch } from './shared/Controls';

const STEPS: { id: WizardRouteName; label: string }[] = [
  { id: WizardRouteName.Home, label: 'Welcome' },
  { id: WizardRouteName.BlockAds, label: 'Ads' },
  { id: WizardRouteName.BlockAnnoyances, label: 'Annoyances' },
  { id: WizardRouteName.BlockPhishingAndMalware, label: 'Security' },
  { id: WizardRouteName.BlockTrackers, label: 'Trackers' },
  { id: WizardRouteName.EnableHttpsFiltering, label: 'HTTPS' },
  { id: WizardRouteName.BrowserCompanion, label: 'Companion' },
  { id: WizardRouteName.Finish, label: 'Finish' },
];

export function OnboardingWizard() {
  const open = useAppStore((s) => s.wizardOpen);
  const setOpen = useAppStore((s) => s.setWizardOpen);
  const settings = useAppStore((s) => s.settings);

  const [step, setStep] = useState<WizardRouteName>(WizardRouteName.Home);

  if (!open || !settings) return null;

  const ps = settings.protectionSettings;
  const ns = settings.networkSettings;
  const stepIndex = STEPS.findIndex((s) => s.id === step);

  const handleClose = async (completed: boolean) => {
    if (completed) {
      await sieveWireBridge.settings.setWizardSettings({
        isWizardNeeded: false,
        lastCompletedStep: WizardRouteName.Finish,
      });
    } else {
      await sieveWireBridge.settings.setWizardSettings({
        lastCompletedStep: step,
      });
    }
    setOpen(false);
    setStep(WizardRouteName.Home);
  };

  const renderStepBody = () => {
    switch (step) {
      case WizardRouteName.Home:
        return (
          <div className="space-y-3">
            <div className="w-10 h-10 rounded-xl bg-[var(--sw-accent)]/12 flex items-center justify-center">
              <Sparkles className="w-5 h-5 text-[var(--sw-accent)]" />
            </div>
            <h2 className="text-lg font-semibold text-[var(--sw-ink)]">Welcome to SieveWire</h2>
            <p className="text-sm text-[var(--sw-ink-muted)] leading-relaxed">
              This 8-step setup configures your local ad-blocking, privacy, security, and HTTPS
              filtering defaults. Zero accounts, zero telemetry, and everything stays on your device.
            </p>
          </div>
        );
      case WizardRouteName.BlockAds:
        return (
          <div className="space-y-4">
            <div className="w-10 h-10 rounded-xl bg-[var(--sw-surface-muted)] flex items-center justify-center">
              <Shield className="w-5 h-5 text-[var(--sw-ink)]" />
            </div>
            <h2 className="text-lg font-semibold text-[var(--sw-ink)]">Block Ads Everywhere</h2>
            <p className="text-sm text-[var(--sw-ink-muted)] leading-relaxed">
              Filters banner, popup, and video ads across browsers and desktop apps using EasyList
              and community mirrors.
            </p>
            <div className="flex items-center justify-between p-3.5 rounded-xl border border-[var(--sw-border)] bg-[var(--sw-canvas)]">
              <span className="text-sm font-medium text-[var(--sw-ink)]">Enable Ad Blocking</span>
              <Switch
                checked={ps.isAdBlockerEnabled}
                onChange={(v) => void sieveWireBridge.adBlocking.setSettings({ isAdBlockerEnabled: v })}
              />
            </div>
          </div>
        );
      case WizardRouteName.BlockAnnoyances:
        return (
          <div className="space-y-4">
            <div className="w-10 h-10 rounded-xl bg-[var(--sw-surface-muted)] flex items-center justify-center">
              <Ban className="w-5 h-5 text-[var(--sw-ink)]" />
            </div>
            <h2 className="text-lg font-semibold text-[var(--sw-ink)]">Hide Annoyances</h2>
            <p className="text-sm text-[var(--sw-ink-muted)] leading-relaxed">
              Suppress cookie consent popups, newsletter modals, and embedded widgets. Enabling this
              records your first-time consent for annoyance filter lists.
            </p>
            <div className="flex items-center justify-between p-3.5 rounded-xl border border-[var(--sw-border)] bg-[var(--sw-canvas)]">
              <span className="text-sm font-medium text-[var(--sw-ink)]">Enable Annoyances Blocking</span>
              <Switch
                checked={ps.annoyancesSettings.enabled}
                onChange={(v) => {
                  void sieveWireBridge.annoyances
                    .setForcedFiltersConsent(v)
                    .then(() => sieveWireBridge.annoyances.setSettings({ enabled: v }));
                }}
              />
            </div>
          </div>
        );
      case WizardRouteName.BlockPhishingAndMalware:
        return (
          <div className="space-y-4">
            <div className="w-10 h-10 rounded-xl bg-[var(--sw-surface-muted)] flex items-center justify-center">
              <ShieldAlert className="w-5 h-5 text-[var(--sw-ink)]" />
            </div>
            <h2 className="text-lg font-semibold text-[var(--sw-ink)]">Phishing & Malware Protection</h2>
            <p className="text-sm text-[var(--sw-ink-muted)] leading-relaxed">
              Checks truncated hash prefixes against known malicious domains. Fail-open design
              ensures network outages never interrupt your browsing.
            </p>
            <div className="flex items-center justify-between p-3.5 rounded-xl border border-[var(--sw-border)] bg-[var(--sw-canvas)]">
              <span className="text-sm font-medium text-[var(--sw-ink)]">Enable Browsing Security</span>
              <Switch
                checked={ps.isBrowsingSecurityEnabled}
                onChange={(v) => void sieveWireBridge.browsingSecurity.setEnabled(v)}
              />
            </div>
          </div>
        );
      case WizardRouteName.BlockTrackers:
        return (
          <div className="space-y-4">
            <div className="w-10 h-10 rounded-xl bg-[var(--sw-surface-muted)] flex items-center justify-center">
              <EyeOff className="w-5 h-5 text-[var(--sw-ink)]" />
            </div>
            <h2 className="text-lg font-semibold text-[var(--sw-ink)]">Block Trackers (Stealth Mode)</h2>
            <p className="text-sm text-[var(--sw-ink-muted)] leading-relaxed">
              Removes tracking headers, sends DNT/Sec-GPC signals, and blocks third-party analytics
              scripts using EasyPrivacy.
            </p>
            <div className="flex items-center justify-between p-3.5 rounded-xl border border-[var(--sw-border)] bg-[var(--sw-canvas)]">
              <span className="text-sm font-medium text-[var(--sw-ink)]">Enable Tracking Protection</span>
              <Switch
                checked={ps.stealthModeSettings.enabled}
                onChange={(v) => void sieveWireBridge.tracking.setSettings({ enabled: v })}
              />
            </div>
          </div>
        );
      case WizardRouteName.EnableHttpsFiltering:
        return (
          <div className="space-y-4">
            <div className="w-10 h-10 rounded-xl bg-[var(--sw-surface-muted)] flex items-center justify-center">
              <Lock className="w-5 h-5 text-[var(--sw-ink)]" />
            </div>
            <h2 className="text-lg font-semibold text-[var(--sw-ink)]">HTTPS Filtering</h2>
            <p className="text-sm text-[var(--sw-ink-muted)] leading-relaxed">
              Generates a unique local Root CA on your machine so ads and trackers inside HTTPS
              pages can be filtered cleanly. Banking/EV exclusions remain respected.
            </p>
            <div className="flex items-center justify-between p-3.5 rounded-xl border border-[var(--sw-border)] bg-[var(--sw-canvas)]">
              <span className="text-sm font-medium text-[var(--sw-ink)]">Enable HTTPS Filtering</span>
              <Switch
                checked={ns.isFilterHttpsEnabled}
                onChange={(v) => void sieveWireBridge.network.setSettings({ isFilterHttpsEnabled: v })}
              />
            </div>
          </div>
        );
      case WizardRouteName.BrowserCompanion:
        return (
          <div className="space-y-4">
            <div className="w-10 h-10 rounded-xl bg-[var(--sw-surface-muted)] flex items-center justify-center">
              <Puzzle className="w-5 h-5 text-[var(--sw-ink)]" />
            </div>
            <h2 className="text-lg font-semibold text-[var(--sw-ink)]">Browser Companion (Optional)</h2>
            <p className="text-sm text-[var(--sw-ink-muted)] leading-relaxed">
              SieveWire works system-wide without a browser extension. You can optionally enable
              local Userscripts / Extensions support later under Protection → Extensions.
            </p>
            <div className="flex items-center justify-between p-3.5 rounded-xl border border-[var(--sw-border)] bg-[var(--sw-canvas)]">
              <span className="text-sm font-medium text-[var(--sw-ink)]">Enable Extensions & Userscripts</span>
              <Switch
                checked={ps.isExtensionsEnabled}
                onChange={(v) => void sieveWireBridge.adBlocking.setSettings({ isExtensionsEnabled: v })}
              />
            </div>
          </div>
        );
      case WizardRouteName.Finish:
      default:
        return (
          <div className="space-y-3">
            <div className="w-10 h-10 rounded-xl bg-emerald-500/15 flex items-center justify-center">
              <CheckCircle2 className="w-5 h-5 text-emerald-500" />
            </div>
            <h2 className="text-lg font-semibold text-[var(--sw-ink)]">You&apos;re All Set</h2>
            <p className="text-sm text-[var(--sw-ink-muted)] leading-relaxed">
              Your preferences are saved locally via SieveWireBridge. You can revisit this wizard
              anytime from Settings → Application Settings.
            </p>
            <div className="grid grid-cols-2 gap-2 pt-2 text-xs">
              <div className="p-2.5 rounded-lg border border-[var(--sw-border-subtle)] bg-[var(--sw-canvas)]">
                Ad Blocking: <strong>{ps.isAdBlockerEnabled ? 'On' : 'Off'}</strong>
              </div>
              <div className="p-2.5 rounded-lg border border-[var(--sw-border-subtle)] bg-[var(--sw-canvas)]">
                Stealth Mode: <strong>{ps.stealthModeSettings.enabled ? 'On' : 'Off'}</strong>
              </div>
              <div className="p-2.5 rounded-lg border border-[var(--sw-border-subtle)] bg-[var(--sw-canvas)]">
                Browsing Security: <strong>{ps.isBrowsingSecurityEnabled ? 'On' : 'Off'}</strong>
              </div>
              <div className="p-2.5 rounded-lg border border-[var(--sw-border-subtle)] bg-[var(--sw-canvas)]">
                HTTPS Filtering: <strong>{ns.isFilterHttpsEnabled ? 'On' : 'Off'}</strong>
              </div>
            </div>
          </div>
        );
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/55 backdrop-blur-[2px]">
      <div
        role="dialog"
        aria-modal="true"
        className="w-full max-w-lg rounded-2xl border border-[var(--sw-border)] bg-[var(--sw-surface)] shadow-2xl overflow-hidden"
      >
        <div className="flex items-center justify-between px-5 py-3.5 border-b border-[var(--sw-border-subtle)]">
          <div className="text-xs font-medium text-[var(--sw-ink-muted)] tabular-nums">
            Setup Wizard · Step {stepIndex + 1} of {STEPS.length} ({STEPS[stepIndex]?.label})
          </div>
          <button
            type="button"
            onClick={() => void handleClose(false)}
            className="p-1 rounded text-[var(--sw-ink-muted)] hover:text-[var(--sw-ink)] cursor-pointer"
            aria-label="Close wizard"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="flex gap-1 px-5 pt-4">
          {STEPS.map((s, idx) => (
            <div
              key={s.id}
              className={`h-1 flex-1 rounded-full transition-colors ${
                idx <= stepIndex ? 'bg-[var(--sw-accent)]' : 'bg-[var(--sw-border)]'
              }`}
            />
          ))}
        </div>

        <div className="p-6 min-h-[210px] flex flex-col justify-center">{renderStepBody()}</div>

        <div className="flex items-center justify-between px-5 py-3.5 border-t border-[var(--sw-border-subtle)] bg-[var(--sw-surface-muted)]">
          <button
            type="button"
            disabled={stepIndex === 0}
            onClick={() => setStep(STEPS[stepIndex - 1].id)}
            className="px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] bg-[var(--sw-surface)] text-[var(--sw-ink)] disabled:opacity-40 cursor-pointer"
          >
            Back
          </button>
          <div className="flex items-center gap-2">
            {step !== WizardRouteName.Finish ? (
              <>
                <button
                  type="button"
                  onClick={() => void handleClose(true)}
                  className="px-3 py-1.5 rounded-lg text-xs font-medium text-[var(--sw-ink-muted)] hover:text-[var(--sw-ink)] cursor-pointer"
                >
                  Skip
                </button>
                <button
                  type="button"
                  onClick={() => setStep(STEPS[stepIndex + 1].id)}
                  className="px-4 py-1.5 rounded-lg text-xs font-medium bg-[var(--sw-accent)] text-white cursor-pointer"
                >
                  Next
                </button>
              </>
            ) : (
              <button
                type="button"
                onClick={() => void handleClose(true)}
                className="px-4 py-1.5 rounded-lg text-xs font-medium bg-[var(--sw-accent)] text-white cursor-pointer"
              >
                Finish Setup
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

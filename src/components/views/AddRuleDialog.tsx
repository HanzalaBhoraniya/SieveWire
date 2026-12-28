import { useEffect, useState } from 'react';
import { X } from 'lucide-react';
import {
  FilteringLogActionCode,
  FilteringLogRecord,
  GeneratedRuleTemplates,
  RuleGenerationOptions,
  sieveWireBridge,
} from '../../contracts';
import { InlineBanner } from '../shared/Controls';

const OPTION_DEFS: {
  flag: RuleGenerationOptions;
  label: string;
  desc: string;
  dnsOnly?: boolean;
  httpOnly?: boolean;
}[] = [
  { flag: RuleGenerationOptions.AllDomains, label: 'AllDomains (1)', desc: 'Broaden rule across matching subdomains.' },
  { flag: RuleGenerationOptions.Important, label: 'Important (2)', desc: 'Append $important modifier.' },
  { flag: RuleGenerationOptions.Thirdparty, label: 'Thirdparty (4)', desc: 'Match $third-party requests only.', httpOnly: true },
  { flag: RuleGenerationOptions.Appname, label: 'Appname (8)', desc: 'Scope rule via $app= executable.', httpOnly: true },
  { flag: RuleGenerationOptions.Removeparam, label: 'Removeparam (16)', desc: 'Append $removeparam modifier.', httpOnly: true },
  { flag: RuleGenerationOptions.DnsType, label: 'DnsType (32)', desc: 'Append $dnstype= for DNS entry.', dnsOnly: true },
];

export function AddRuleDialog({
  record,
  initialAction = FilteringLogActionCode.Block,
  onClose,
  onSaved,
}: {
  record: FilteringLogRecord | null;
  initialAction?: FilteringLogActionCode;
  onClose: () => void;
  onSaved: (ruleText: string, action: FilteringLogActionCode) => void;
}) {
  const [action, setAction] = useState<FilteringLogActionCode>(initialAction);
  const [bundle, setBundle] = useState<GeneratedRuleTemplates | null>(null);
  const [selectedTemplateId, setSelectedTemplateId] = useState('');
  const [options, setOptions] = useState<number>(0);
  const [previewRule, setPreviewRule] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    setAction(initialAction);
  }, [initialAction, record?.requestArgId]);

  useEffect(() => {
    if (!record) return;
    void sieveWireBridge.filteringLog.getRuleTemplates(record, action).then((res) => {
      setBundle(res);
      const first = res.templates[0];
      setSelectedTemplateId(first?.templateId ?? '');
      setOptions(res.suggestedOptions);
    });
  }, [record, action]);

  useEffect(() => {
    if (!record || !bundle) return;
    const tpl = bundle.templates.find((t) => t.templateId === selectedTemplateId) ?? bundle.templates[0];
    if (!tpl) return;
    void sieveWireBridge.filteringLog
      .generateRuleFromTemplate(tpl.template, options, record)
      .then(setPreviewRule);
  }, [record, bundle, selectedTemplateId, options]);

  if (!record) return null;

  const scope: 'dns' | 'http' = record.isDnsBased ? 'dns' : 'http';

  const toggleOption = (flag: RuleGenerationOptions) => {
    setOptions((prev) => (prev & flag ? prev & ~flag : prev | flag));
  };

  const handleSave = async () => {
    const clean = previewRule.trim();
    if (!clean) {
      setError('Rule preview cannot be empty.');
      return;
    }
    setSaving(true);
    setError(null);
    const existing = await sieveWireBridge.filterEditor.getUserRules(scope);
    const next = existing.includes(clean) ? existing : [...existing, clean];
    const res = await sieveWireBridge.filterEditor.saveUserRules(scope, next);
    setSaving(false);
    if (res.errorCode !== 0) {
      setError(res.errorDescription);
      return;
    }
    onSaved(clean, action);
    onClose();
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/55 backdrop-blur-[1px]">
      <div
        role="dialog"
        aria-modal="true"
        className="w-full max-w-xl rounded-xl border border-[var(--sw-border)] bg-[var(--sw-surface)] shadow-2xl overflow-hidden"
      >
        <div className="flex items-center justify-between px-5 py-3.5 border-b border-[var(--sw-border-subtle)]">
          <div className="min-w-0">
            <h3 className="text-sm font-semibold text-[var(--sw-ink)]">
              Create {record.isDnsBased ? 'DNS' : 'HTTP'} Rule
            </h3>
            <p className="text-xs font-mono text-[var(--sw-ink-muted)] truncate mt-0.5">{record.host}</p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1 rounded text-[var(--sw-ink-muted)] hover:text-[var(--sw-ink)] cursor-pointer"
            aria-label="Close rule dialog"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-5 space-y-4">
          {error && <InlineBanner tone="error" message={error} onDismiss={() => setError(null)} />}

          {/* Action Toggle */}
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setAction(FilteringLogActionCode.Block)}
              className={`flex-1 py-2 rounded-lg text-xs font-semibold border transition-colors cursor-pointer ${
                action === FilteringLogActionCode.Block
                  ? 'border-red-500/40 bg-red-500/12 text-red-700 dark:text-red-300'
                  : 'border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink-muted)]'
              }`}
            >
              Block (0)
            </button>
            <button
              type="button"
              onClick={() => setAction(FilteringLogActionCode.Unblock)}
              className={`flex-1 py-2 rounded-lg text-xs font-semibold border transition-colors cursor-pointer ${
                action === FilteringLogActionCode.Unblock
                  ? 'border-emerald-500/40 bg-emerald-500/12 text-emerald-700 dark:text-emerald-300'
                  : 'border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink-muted)]'
              }`}
            >
              Unblock (1)
            </button>
          </div>

          {/* Template Picker */}
          <div>
            <div className="text-xs font-medium text-[var(--sw-ink)] mb-1.5">Rule Template</div>
            <div className="space-y-1.5">
              {bundle?.templates.map((tpl) => (
                <label
                  key={tpl.templateId}
                  className={`flex items-center gap-2.5 px-3 py-2 rounded-lg border text-xs font-mono cursor-pointer transition-colors ${
                    selectedTemplateId === tpl.templateId
                      ? 'border-[var(--sw-accent)] bg-[var(--sw-accent)]/8 text-[var(--sw-ink)]'
                      : 'border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink-muted)]'
                  }`}
                >
                  <input
                    type="radio"
                    name="rule-template"
                    checked={selectedTemplateId === tpl.templateId}
                    onChange={() => setSelectedTemplateId(tpl.templateId)}
                  />
                  <span className="truncate">{tpl.template}</span>
                </label>
              ))}
            </div>
          </div>

          {/* RuleGenerationOptions Checkboxes */}
          <div>
            <div className="text-xs font-medium text-[var(--sw-ink)] mb-1.5">RuleGenerationOptions</div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              {OPTION_DEFS.filter((def) => {
                if (record.isDnsBased && def.httpOnly) return false;
                if (!record.isDnsBased && def.dnsOnly) return false;
                return true;
              }).map((def) => (
                <label
                  key={def.flag}
                  className="flex items-start gap-2 p-2 rounded-lg border border-[var(--sw-border-subtle)] bg-[var(--sw-canvas)] cursor-pointer"
                >
                  <input
                    type="checkbox"
                    className="mt-0.5"
                    checked={Boolean(options & def.flag)}
                    onChange={() => toggleOption(def.flag)}
                  />
                  <div className="min-w-0">
                    <div className="text-xs font-medium text-[var(--sw-ink)]">{def.label}</div>
                    <div className="text-[11px] text-[var(--sw-ink-muted)] leading-snug">{def.desc}</div>
                  </div>
                </label>
              ))}
            </div>
          </div>

          {/* Editable Live Preview */}
          <div>
            <label className="block text-xs font-medium text-[var(--sw-ink)] mb-1">
              Rule Preview (saves to {scope === 'dns' ? 'sievewire_dns_user_filter.txt' : 'sievewire_user_filter.txt'})
            </label>
            <input
              type="text"
              value={previewRule}
              onChange={(e) => setPreviewRule(e.target.value)}
              className="w-full px-3 py-2 rounded-lg text-xs font-mono border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)] focus:outline-none focus:ring-1 focus:ring-[var(--sw-accent)]"
            />
          </div>
        </div>

        <div className="flex items-center justify-end gap-2 px-5 py-3 border-t border-[var(--sw-border-subtle)] bg-[var(--sw-surface-muted)]">
          <button
            type="button"
            onClick={onClose}
            className="px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] bg-[var(--sw-surface)] text-[var(--sw-ink)] cursor-pointer"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={saving}
            onClick={() => void handleSave()}
            className="px-4 py-1.5 rounded-lg text-xs font-medium bg-[var(--sw-accent)] text-white disabled:opacity-50 cursor-pointer"
          >
            {saving ? 'Saving…' : 'Save & Apply'}
          </button>
        </div>
      </div>
    </div>
  );
}

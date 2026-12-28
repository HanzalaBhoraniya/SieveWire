import { useMemo, useState } from 'react';
import { Ban, Check, Copy, ShieldCheck, X } from 'lucide-react';
import { FilteringLogActionCode, FilteringLogRecord } from '../../contracts';
import {
  LOG_BLOCK_TYPE_LABELS,
  LOG_RECORD_TYPE_LABELS,
  MAX_PREVIEW_CONTENT_SIZE,
  formatPreviewWithSoftWrap,
} from '../../utils/logSimulator';
import { formatBytesCompact } from '../../utils/validators';
import { InlineBanner } from '../shared/Controls';

const FIRED_RULE_KEYS: { key: keyof FilteringLogRecord; label: string }[] = [
  { key: 'firedBadFilterRules', label: 'FiredBadFilterRules' },
  { key: 'firedBasicContentRules', label: 'FiredBasicContentRules' },
  { key: 'firedContentRules', label: 'FiredContentRules' },
  { key: 'firedCookieRules', label: 'FiredCookieRules' },
  { key: 'firedCspRules', label: 'FiredCspRules' },
  { key: 'firedExtensionRules', label: 'FiredExtensionRules' },
  { key: 'firedHlsRules', label: 'FiredHlsRules' },
  { key: 'firedJsonPruneRules', label: 'FiredJsonPruneRules' },
  { key: 'firedPermissionsRules', label: 'FiredPermissionsRules' },
  { key: 'firedReferrerPolicyRules', label: 'FiredReferrerPolicyRules' },
  { key: 'firedRemoveHeaderRules', label: 'FiredRemoveHeaderRules' },
  { key: 'firedRemoveParamRules', label: 'FiredRemoveParamRules' },
  { key: 'firedReplaceRules', label: 'FiredReplaceRules' },
  { key: 'firedStealthRules', label: 'FiredStealthRules' },
  { key: 'firedUrlTransformRules', label: 'FiredUrlTransformRules' },
  { key: 'firedXmlPruneRules', label: 'FiredXmlPruneRules' },
];

export function LogInspectorDrawer({
  record,
  onClose,
  onOpenRuleDialog,
}: {
  record: FilteringLogRecord | null;
  onClose: () => void;
  onOpenRuleDialog: (record: FilteringLogRecord, action: FilteringLogActionCode) => void;
}) {
  const [tab, setTab] = useState<0 | 1 | 2 | 3>(0);
  const [wrapPreview, setWrapPreview] = useState(true);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const previewInfo = useMemo(() => {
    if (!record) return null;
    if (record.responseSizeBytes > MAX_PREVIEW_CONTENT_SIZE) {
      return { overCap: true, text: '', wrappedLines: 0 };
    }
    const raw = record.previewBody ?? '';
    if (!raw) return { overCap: false, text: '', wrappedLines: 0 };
    const wrapped = formatPreviewWithSoftWrap(raw);
    return { overCap: false, text: wrapped.text, rawText: raw, wrappedLines: wrapped.wrappedLines };
  }, [record]);

  if (!record) return null;

  const copyText = (id: string, text: string) => {
    void navigator.clipboard?.writeText(text);
    setCopiedId(id);
    window.setTimeout(() => setCopiedId(null), 1400);
  };

  const nonEmptyRuleLists = FIRED_RULE_KEYS.map(({ key, label }) => ({
    label,
    items: (record[key] as string[]) ?? [],
  })).filter((g) => g.items.length > 0);

  const effectiveType = record.usePostAppliedLogRecordType && record.postAppliedLogRecordType !== null && record.postAppliedLogRecordType !== undefined
    ? record.postAppliedLogRecordType
    : record.logRecordType;

  return (
    <aside className="flex flex-col rounded-xl border border-[var(--sw-border)] bg-[var(--sw-surface)] overflow-hidden h-full min-h-[420px]">
      {/* Drawer Header */}
      <div className="flex items-start justify-between gap-3 px-4 py-3 border-b border-[var(--sw-border-subtle)] bg-[var(--sw-surface-muted)]">
        <div className="min-w-0">
          <div className="flex items-center gap-2 flex-wrap">
            <span className="text-xs font-semibold text-[var(--sw-ink)]">
              {LOG_RECORD_TYPE_LABELS[effectiveType]}
            </span>
            <span className="text-[11px] font-mono text-[var(--sw-ink-muted)]">
              {LOG_BLOCK_TYPE_LABELS[record.blockType]} ({record.blockType})
            </span>
            {record.usePostAppliedLogRecordType && (
              <span className="text-[10px] font-mono px-1.5 py-0.5 rounded border border-blue-500/30 bg-blue-500/10 text-blue-700 dark:text-blue-300">
                Post-applied
              </span>
            )}
          </div>
          <div className="text-xs font-mono text-[var(--sw-ink-muted)] break-all mt-0.5 line-clamp-2">
            {record.url}
          </div>
        </div>
        <button
          type="button"
          onClick={onClose}
          className="p-1 rounded text-[var(--sw-ink-muted)] hover:text-[var(--sw-ink)] cursor-pointer shrink-0"
          aria-label="Close inspector"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      {/* Quick Actions */}
      <div className="flex items-center gap-2 px-4 py-2 border-b border-[var(--sw-border-subtle)]">
        <button
          type="button"
          onClick={() => onOpenRuleDialog(record, FilteringLogActionCode.Block)}
          className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-medium border border-red-500/30 bg-red-500/10 text-red-700 dark:text-red-300 hover:bg-red-500/20 cursor-pointer"
        >
          <Ban className="w-3 h-3" />
          Block
        </button>
        <button
          type="button"
          onClick={() => onOpenRuleDialog(record, FilteringLogActionCode.Unblock)}
          className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-medium border border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 hover:bg-emerald-500/20 cursor-pointer"
        >
          <ShieldCheck className="w-3 h-3" />
          Unblock
        </button>
        <span className="ms-auto text-[11px] font-mono text-[var(--sw-ink-muted)] tabular-nums">
          Req #{record.requestId} · Conn #{record.connectionId}
        </span>
      </div>

      {/* 4 Exact Tabs */}
      <div className="flex border-b border-[var(--sw-border-subtle)] px-2 bg-[var(--sw-canvas)]">
        {[
          { idx: 0 as const, label: 'General' },
          { idx: 1 as const, label: 'Network' },
          { idx: 2 as const, label: 'Preview' },
          { idx: 3 as const, label: 'Html' },
        ].map((t) => (
          <button
            key={t.idx}
            type="button"
            onClick={() => setTab(t.idx)}
            className={`px-3 py-2 text-xs font-medium border-b-2 transition-colors cursor-pointer ${
              tab === t.idx
                ? 'border-[var(--sw-accent)] text-[var(--sw-ink)]'
                : 'border-transparent text-[var(--sw-ink-muted)] hover:text-[var(--sw-ink)]'
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {/* Tab Body */}
      <div className="flex-1 overflow-y-auto p-4 space-y-4 text-xs">
        {tab === 0 && (
          <>
            <dl className="grid grid-cols-[135px_1fr] gap-y-2 gap-x-3">
              <dt className="text-[var(--sw-ink-muted)]">URL</dt>
              <dd className="font-mono break-all text-[var(--sw-ink)]">{record.url}</dd>
              <dt className="text-[var(--sw-ink-muted)]">Host</dt>
              <dd className="font-mono text-[var(--sw-ink)]">{record.host}</dd>
              <dt className="text-[var(--sw-ink-muted)]">Method / Protocol</dt>
              <dd className="font-mono text-[var(--sw-ink)]">{record.method} · {record.protocolType}</dd>
              <dt className="text-[var(--sw-ink-muted)]">Status</dt>
              <dd className="font-mono text-[var(--sw-ink)]">{record.statusString ?? record.statusCode}</dd>
              <dt className="text-[var(--sw-ink-muted)]">Application</dt>
              <dd className="font-mono break-all text-[var(--sw-ink)]">{record.appPath} (PID {record.processId})</dd>
              <dt className="text-[var(--sw-ink-muted)]">Elapsed</dt>
              <dd className="font-mono tabular-nums text-[var(--sw-ink)]">{record.processRequestElapsedString}</dd>
              <dt className="text-[var(--sw-ink-muted)]">Remote IP</dt>
              <dd className="font-mono text-[var(--sw-ink)]">{record.remoteIpAddress ?? '—'}</dd>
              <dt className="text-[var(--sw-ink-muted)]">Third-Party</dt>
              <dd className="text-[var(--sw-ink)]">{record.isThirdParty ? 'Yes' : 'No (First-Party)'}</dd>
              <dt className="text-[var(--sw-ink-muted)]">Outbound Proxy</dt>
              <dd className="text-[var(--sw-ink)]">{record.isOutboundProxyUsed ? 'Yes' : 'Direct / System'}</dd>
              {record.hasTlsInfo && (
                <>
                  <dt className="text-[var(--sw-ink-muted)]">TLS Version</dt>
                  <dd className="font-mono text-[var(--sw-ink)]">{record.tlsVersion}</dd>
                  <dt className="text-[var(--sw-ink-muted)]">Cipher</dt>
                  <dd className="font-mono break-all text-[var(--sw-ink)]">{record.cipher}</dd>
                  <dt className="text-[var(--sw-ink-muted)]">Certificate Issuer</dt>
                  <dd className="text-[var(--sw-ink)]">{record.certificateIssuer}</dd>
                  <dt className="text-[var(--sw-ink-muted)]">ECH Status</dt>
                  <dd className="text-[var(--sw-ink)]">{record.echStateText}</dd>
                </>
              )}
              {record.isDnsBased && (
                <>
                  <dt className="text-[var(--sw-ink-muted)]">DNS Answer</dt>
                  <dd className="font-mono text-[var(--sw-ink)]">{record.dnsAnswer ?? '—'}</dd>
                  <dt className="text-[var(--sw-ink-muted)]">DNS Status / Type</dt>
                  <dd className="font-mono text-[var(--sw-ink)]">{record.dnsStatus ?? '—'} · {record.dnsType ?? 'A'}</dd>
                  <dt className="text-[var(--sw-ink-muted)]">DNS Upstream</dt>
                  <dd className="font-mono break-all text-[var(--sw-ink)]">{record.dnsUpstream ?? '—'}</dd>
                </>
              )}
              {record.appliedStealthModeOptionsString && (
                <>
                  <dt className="text-[var(--sw-ink-muted)]">Stealth Options</dt>
                  <dd className="text-[var(--sw-ink)]">{record.appliedStealthModeOptionsString}</dd>
                </>
              )}
              {record.firedFilter && (
                <>
                  <dt className="text-[var(--sw-ink-muted)]">Fired Filter</dt>
                  <dd className="text-[var(--sw-ink)] font-medium">{record.firedFilter}</dd>
                </>
              )}
              {record.rule && (
                <>
                  <dt className="text-[var(--sw-ink-muted)]">Primary Rule</dt>
                  <dd className="font-mono break-all text-[var(--sw-ink)] bg-[var(--sw-canvas)] px-2 py-1 rounded border border-[var(--sw-border-subtle)]">
                    {record.rule}
                  </dd>
                </>
              )}
            </dl>

            {nonEmptyRuleLists.length > 0 && (
              <div className="pt-3 border-t border-[var(--sw-border-subtle)] space-y-2.5">
                <div className="font-semibold text-[var(--sw-ink)]">
                  Fired Rule Lists ({nonEmptyRuleLists.length} of 16 active)
                </div>
                {nonEmptyRuleLists.map((group) => (
                  <div key={group.label} className="rounded-lg border border-[var(--sw-border-subtle)] bg-[var(--sw-canvas)] p-2.5">
                    <div className="text-[11px] font-mono text-[var(--sw-ink-muted)] mb-1">{group.label}</div>
                    <ul className="space-y-1">
                      {group.items.map((r) => (
                        <li key={r} className="font-mono text-[11px] text-[var(--sw-ink)] break-all">
                          {r}
                        </li>
                      ))}
                    </ul>
                  </div>
                ))}
              </div>
            )}
          </>
        )}

        {tab === 1 && (
          <div className="space-y-4">
            <div className="grid grid-cols-2 gap-2.5">
              <div className="p-2.5 rounded-lg border border-[var(--sw-border-subtle)] bg-[var(--sw-canvas)]">
                <div className="text-[var(--sw-ink-muted)]">Request Size</div>
                <div className="font-mono font-semibold text-[var(--sw-ink)] tabular-nums mt-0.5">
                  {formatBytesCompact(record.requestSizeBytes)}
                </div>
              </div>
              <div className="p-2.5 rounded-lg border border-[var(--sw-border-subtle)] bg-[var(--sw-canvas)]">
                <div className="text-[var(--sw-ink-muted)]">Response Size</div>
                <div className="font-mono font-semibold text-[var(--sw-ink)] tabular-nums mt-0.5">
                  {formatBytesCompact(record.responseSizeBytes)}
                </div>
              </div>
            </div>

            {record.redirectUrl && (
              <div>
                <div className="font-semibold text-[var(--sw-ink)] mb-1">Redirect URL</div>
                <div className="font-mono break-all p-2 rounded-lg bg-[var(--sw-canvas)] border border-[var(--sw-border-subtle)]">
                  {record.redirectUrl}
                </div>
              </div>
            )}

            {(record.originalCookie || record.modifiedCookie) && (
              <div className="space-y-2">
                <div className="font-semibold text-[var(--sw-ink)]">Cookie Diff</div>
                <div className="rounded-lg border border-red-500/25 bg-red-500/8 p-2.5">
                  <div className="text-[10px] uppercase tracking-wider text-red-700 dark:text-red-300 mb-1">Original Cookie</div>
                  <div className="font-mono break-all text-[var(--sw-ink)]">{record.originalCookie ?? '—'}</div>
                </div>
                <div className="rounded-lg border border-emerald-500/25 bg-emerald-500/8 p-2.5">
                  <div className="text-[10px] uppercase tracking-wider text-emerald-700 dark:text-emerald-300 mb-1">Modified Cookie</div>
                  <div className="font-mono break-all text-[var(--sw-ink)]">{record.modifiedCookie ?? 'Removed'}</div>
                </div>
              </div>
            )}

            {/* Request Headers */}
            <div>
              <div className="flex items-center justify-between mb-1.5">
                <span className="font-semibold text-[var(--sw-ink)]">Request Headers</span>
                <button
                  type="button"
                  onClick={() => copyText('req', record.requestHeadersString)}
                  className="inline-flex items-center gap-1 text-[11px] text-[var(--sw-accent)] hover:underline cursor-pointer"
                >
                  {copiedId === 'req' ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                  {copiedId === 'req' ? 'Copied' : 'Copy'}
                </button>
              </div>
              <div className="rounded-lg border border-[var(--sw-border-subtle)] bg-[var(--sw-canvas)] divide-y divide-[var(--sw-border-subtle)]">
                {Object.entries(record.requestHeaders).map(([k, v]) => (
                  <div key={k} className="grid grid-cols-[120px_1fr] gap-2 px-2.5 py-1.5 font-mono text-[11px]">
                    <span className="text-[var(--sw-ink-muted)] truncate">{k}</span>
                    <span className="text-[var(--sw-ink)] break-all">{v}</span>
                  </div>
                ))}
              </div>
            </div>

            {/* Response Headers */}
            <div>
              <div className="flex items-center justify-between mb-1.5">
                <span className="font-semibold text-[var(--sw-ink)]">Response Headers</span>
                <button
                  type="button"
                  onClick={() => copyText('res', record.responseHeadersString)}
                  className="inline-flex items-center gap-1 text-[11px] text-[var(--sw-accent)] hover:underline cursor-pointer"
                >
                  {copiedId === 'res' ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                  {copiedId === 'res' ? 'Copied' : 'Copy'}
                </button>
              </div>
              <div className="rounded-lg border border-[var(--sw-border-subtle)] bg-[var(--sw-canvas)] divide-y divide-[var(--sw-border-subtle)]">
                {Object.entries(record.responseHeaders).map(([k, v]) => (
                  <div key={k} className="grid grid-cols-[120px_1fr] gap-2 px-2.5 py-1.5 font-mono text-[11px]">
                    <span className="text-[var(--sw-ink-muted)] truncate">{k}</span>
                    <span className="text-[var(--sw-ink)] break-all">{v}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {tab === 2 && (
          <div className="space-y-3">
            {previewInfo?.overCap ? (
              <InlineBanner
                tone="warning"
                title="Preview disabled (3 MiB hard cap)"
                message={`Response body is ${formatBytesCompact(record.responseSizeBytes)}, exceeding MAX_PREVIEW_CONTENT_SIZE (3,145,728 bytes).`}
              />
            ) : record.previewType === 'image' ? (
              <div className="space-y-2.5">
                <div className="text-[var(--sw-ink-muted)]">
                  Image guard: {record.previewImageDimensions?.width ?? 1}×{record.previewImageDimensions?.height ?? 1} px minimum check passed.
                </div>
                <div className="flex items-center justify-center p-6 rounded-lg border border-dashed border-[var(--sw-border)] bg-[var(--sw-canvas)]">
                  <div className="text-center space-y-1">
                    <div
                      className="mx-auto border border-[var(--sw-accent)] bg-[var(--sw-accent)]/20"
                      style={{
                        width: Math.max(8, Math.min(120, (record.previewImageDimensions?.width ?? 1) * 8)),
                        height: Math.max(8, Math.min(120, (record.previewImageDimensions?.height ?? 1) * 8)),
                      }}
                    />
                    <div className="text-[11px] font-mono text-[var(--sw-ink-muted)]">
                      {record.previewImageDimensions?.width ?? 1}×{record.previewImageDimensions?.height ?? 1} px tracking pixel
                    </div>
                  </div>
                </div>
              </div>
            ) : previewInfo?.text ? (
              <>
                <div className="flex items-center justify-between gap-2 flex-wrap">
                  <span className="text-[11px] text-[var(--sw-ink-muted)] tabular-nums">
                    {previewInfo.wrappedLines > 0
                      ? `Soft-wrapped ${previewInfo.wrappedLines} long line(s) at 1,024 chars`
                      : 'Body within 1,024-char line limit'}
                  </span>
                  <button
                    type="button"
                    onClick={() => setWrapPreview((w) => !w)}
                    className="px-2 py-1 rounded text-[11px] font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] cursor-pointer"
                  >
                    {wrapPreview ? 'Show Raw' : 'Show Wrapped (1,024)'}
                  </button>
                </div>
                <pre className="p-3 rounded-lg border border-[var(--sw-border-subtle)] bg-[var(--sw-canvas)] font-mono text-[11px] leading-relaxed overflow-x-auto whitespace-pre-wrap break-all text-[var(--sw-ink)]">
                  {wrapPreview ? previewInfo.text : previewInfo.rawText}
                </pre>
              </>
            ) : (
              <div className="py-8 text-center text-[var(--sw-ink-muted)]">
                No previewable body captured for this record.
              </div>
            )}
          </div>
        )}

        {tab === 3 && (
          <div className="space-y-3">
            {record.elementContentOverview || record.elementContent ? (
              <>
                {record.elementContentOverview && (
                  <div>
                    <div className="font-semibold text-[var(--sw-ink)] mb-1">Element Overview</div>
                    <div className="p-2.5 rounded-lg border border-[var(--sw-border-subtle)] bg-[var(--sw-canvas)] font-mono text-[11px] text-[var(--sw-ink)] break-all">
                      {record.elementContentOverview}
                    </div>
                  </div>
                )}
                {record.elementContent && (
                  <div>
                    <div className="font-semibold text-[var(--sw-ink)] mb-1">Full Removed / Modified HTML</div>
                    <pre className="p-3 rounded-lg border border-[var(--sw-border-subtle)] bg-[var(--sw-canvas)] font-mono text-[11px] leading-relaxed overflow-x-auto text-[var(--sw-ink)]">
                      {record.elementContent}
                    </pre>
                  </div>
                )}
              </>
            ) : (
              <div className="py-8 text-center text-[var(--sw-ink-muted)]">
                No HTML element modifications recorded for this entry.
              </div>
            )}
          </div>
        )}
      </div>
    </aside>
  );
}

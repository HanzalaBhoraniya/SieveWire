import { useMemo, useState } from 'react';
import {
  Code2,
  Database,
  Plus,
  RefreshCw,
  Trash2,
  X,
} from 'lucide-react';
import { GmStorageEntry, UserScriptInfo, sieveWireBridge } from '../../contracts';
import { useAppStore } from '../../store/useAppStore';
import { ConfirmDialog, InlineBanner, PageHeader, SectionCard, Switch } from '../shared/Controls';

interface ParsedMeta {
  name: string;
  version: string;
  description: string;
  matches: string[];
  excludes: string[];
  grants: string[];
  connects: string[];
}

function parseUserscriptMetadata(code: string): ParsedMeta {
  const meta: ParsedMeta = {
    name: 'Untitled Userscript',
    version: '1.0.0',
    description: '',
    matches: [],
    excludes: [],
    grants: [],
    connects: [],
  };
  const lines = code.split(/\r?\n/);
  for (const line of lines) {
    const m = line.match(/^\s*\/\/\s*@(\w+)\s+(.+)$/);
    if (!m) continue;
    const key = m[1].toLowerCase();
    const val = m[2].trim();
    if (key === 'name') meta.name = val;
    else if (key === 'version') meta.version = val;
    else if (key === 'description') meta.description = val;
    else if (key === 'match') meta.matches.push(val);
    else if (key === 'exclude') meta.excludes.push(val);
    else if (key === 'grant') meta.grants.push(val);
    else if (key === 'connect') meta.connects.push(val);
  }
  return meta;
}

const STARTER_SCRIPT = `// ==UserScript==
// @name         New SieveWire Helper
// @version      0.1.0
// @description  Custom local userscript.
// @match        https://example.org/*
// @grant        GM_getValue
// @grant        GM_setValue
// ==/UserScript==

(() => {
  console.log('SieveWire userscript ready');
})();`;

export function ExtensionsManagerView() {
  const settings = useAppStore((s) => s.settings);
  const [banner, setBanner] = useState<{ tone: 'success' | 'error' | 'info'; msg: string } | null>(null);
  const [checking, setChecking] = useState(false);

  // Editor Modal
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editorTab, setEditorTab] = useState<'code' | 'storage'>('code');
  const [codeDraft, setCodeDraft] = useState('');

  // GM_* CRUD state
  const [gmKey, setGmKey] = useState('');
  const [gmVal, setGmVal] = useState('');

  // Install modal
  const [installOpen, setInstallOpen] = useState(false);
  const [installSource, setInstallSource] = useState(STARTER_SCRIPT);
  const [deleteTarget, setDeleteTarget] = useState<UserScriptInfo | null>(null);

  const editingScript = useMemo(
    () => settings?.userscripts.find((s) => s.id === editingId) ?? null,
    [settings?.userscripts, editingId]
  );

  const parsedMeta = useMemo(() => parseUserscriptMetadata(codeDraft), [codeDraft]);

  if (!settings) return null;

  const openEditor = (script: UserScriptInfo, tab: 'code' | 'storage' = 'code') => {
    setEditingId(script.id);
    setEditorTab(tab);
    setCodeDraft(script.code);
    setGmKey('');
    setGmVal('');
  };

  const handleSaveCode = async () => {
    if (!editingScript) return;
    const meta = parseUserscriptMetadata(codeDraft);
    const updated: UserScriptInfo = {
      ...editingScript,
      name: meta.name,
      version: meta.version,
      description: meta.description || editingScript.description,
      matches: meta.matches,
      excludes: meta.excludes,
      grants: meta.grants,
      connects: meta.connects,
      code: codeDraft,
    };
    await sieveWireBridge.extensions.saveUserscript(updated);
    setBanner({ tone: 'success', msg: `Saved "${updated.name}" v${updated.version}.` });
  };

  const handleInstall = async () => {
    const trimmed = installSource.trim();
    if (!trimmed) return;
    const code = trimmed.startsWith('https://')
      ? `// ==UserScript==\n// @name         Imported Script\n// @version      1.0.0\n// @description  Installed from ${trimmed}\n// @match        https://*/*\n// @grant        GM_getValue\n// ==/UserScript==\n\n// Source URL: ${trimmed}\n`
      : trimmed;
    const meta = parseUserscriptMetadata(code);
    await sieveWireBridge.extensions.addUserscript({
      id: `us-${Date.now().toString(36)}`,
      name: meta.name,
      version: meta.version,
      description: meta.description || 'Custom local userscript',
      enabled: true,
      matches: meta.matches.length ? meta.matches : ['https://*/*'],
      excludes: meta.excludes,
      grants: meta.grants,
      connects: meta.connects,
      sourceUrl: trimmed.startsWith('https://') ? trimmed : undefined,
      code,
      gmValues: [],
    });
    setInstallOpen(false);
    setInstallSource(STARTER_SCRIPT);
    setBanner({ tone: 'success', msg: `Installed userscript "${meta.name}".` });
  };

  const handleUpsertGm = async () => {
    if (!editingScript || !gmKey.trim()) return;
    const entry: GmStorageEntry = { key: gmKey.trim(), val: gmVal, updatedAt: Date.now() };
    await sieveWireBridge.extensions.upsertGmValue(editingScript.id, entry);
    setGmKey('');
    setGmVal('');
  };

  return (
    <div className="space-y-5">
      <PageHeader
        title="Extensions & Userscripts"
        subtitle="Manage local userscripts with live metadata parsing and GM_* SQLite storage inspection."
        actions={
          <>
            <button
              type="button"
              onClick={() => {
                setChecking(true);
                void sieveWireBridge.extensions.checkUpdates().then(() => {
                  setChecking(false);
                  setBanner({ tone: 'success', msg: 'Checked updates for all installed userscripts.' });
                });
              }}
              disabled={checking}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] bg-[var(--sw-surface)] text-[var(--sw-ink)] cursor-pointer"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${checking ? 'animate-spin' : ''}`} />
              Check Updates
            </button>
            <button
              type="button"
              onClick={() => setInstallOpen(true)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-[var(--sw-accent)] text-white cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" />
              Install Userscript
            </button>
          </>
        }
      />

      {banner && <InlineBanner tone={banner.tone} message={banner.msg} onDismiss={() => setBanner(null)} />}

      <SectionCard>
        <div className="flex items-center justify-between gap-4">
          <div>
            <div className="text-sm font-medium text-[var(--sw-ink)]">Enable Extensions & Userscripts</div>
            <div className="text-xs text-[var(--sw-ink-muted)] mt-0.5">
              Injects enabled userscripts on matching pages with isolated GM_* key-value storage.
            </div>
          </div>
          <Switch
            checked={settings.protectionSettings.isExtensionsEnabled}
            onChange={(v) => void sieveWireBridge.adBlocking.setSettings({ isExtensionsEnabled: v })}
          />
        </div>
      </SectionCard>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {settings.userscripts.map((script) => (
          <div
            key={script.id}
            className="flex flex-col justify-between rounded-xl border border-[var(--sw-border)] bg-[var(--sw-surface)] p-4"
          >
            <div>
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <h3 className="text-sm font-semibold text-[var(--sw-ink)] truncate">{script.name}</h3>
                    <span className="text-[11px] font-mono text-[var(--sw-ink-muted)]">v{script.version}</span>
                  </div>
                  <p className="text-xs text-[var(--sw-ink-muted)] mt-1 leading-relaxed">{script.description}</p>
                </div>
                <Switch
                  checked={script.enabled}
                  disabled={!settings.protectionSettings.isExtensionsEnabled}
                  label={`Toggle ${script.name}`}
                  onChange={(v) => void sieveWireBridge.extensions.toggleUserscript(script.id, v)}
                />
              </div>

              <div className="mt-3 space-y-1 text-[11px] font-mono text-[var(--sw-ink-muted)]">
                <div className="truncate">@match: {script.matches.join(', ') || '*'}</div>
                <div className="truncate">@grant: {script.grants.join(', ') || 'none'}</div>
                <div>gm_values: {script.gmValues.length} key(s)</div>
              </div>
            </div>

            <div className="flex items-center justify-between gap-2 mt-4 pt-3 border-t border-[var(--sw-border-subtle)]">
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => openEditor(script, 'code')}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] hover:bg-[var(--sw-surface-muted)] cursor-pointer"
                >
                  <Code2 className="w-3.5 h-3.5" />
                  Edit Code
                </button>
                <button
                  type="button"
                  onClick={() => openEditor(script, 'storage')}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-xs font-medium border border-[var(--sw-border)] text-[var(--sw-ink)] hover:bg-[var(--sw-surface-muted)] cursor-pointer"
                >
                  <Database className="w-3.5 h-3.5" />
                  GM_* ({script.gmValues.length})
                </button>
              </div>
              <button
                type="button"
                onClick={() => setDeleteTarget(script)}
                className="p-1.5 rounded text-[var(--sw-ink-muted)] hover:text-red-500 cursor-pointer"
                aria-label={`Delete ${script.name}`}
              >
                <Trash2 className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        ))}
      </div>

      {/* Userscript Editor + GM_* Modal */}
      {editingScript && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/55 backdrop-blur-[1px]">
          <div className="w-full max-w-4xl max-h-[88vh] flex flex-col rounded-xl border border-[var(--sw-border)] bg-[var(--sw-surface)] shadow-2xl overflow-hidden">
            <div className="flex items-center justify-between px-5 py-3.5 border-b border-[var(--sw-border-subtle)] bg-[var(--sw-surface-muted)]">
              <div className="min-w-0">
                <h3 className="text-sm font-semibold text-[var(--sw-ink)]">{editingScript.name}</h3>
                <p className="text-[11px] font-mono text-[var(--sw-ink-muted)]">
                  v{editingScript.version} · {editingScript.id}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setEditingId(null)}
                className="p-1 rounded text-[var(--sw-ink-muted)] hover:text-[var(--sw-ink)] cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="flex border-b border-[var(--sw-border-subtle)] px-4 bg-[var(--sw-canvas)]">
              <button
                type="button"
                onClick={() => setEditorTab('code')}
                className={`px-3 py-2 text-xs font-medium border-b-2 cursor-pointer ${
                  editorTab === 'code'
                    ? 'border-[var(--sw-accent)] text-[var(--sw-ink)]'
                    : 'border-transparent text-[var(--sw-ink-muted)]'
                }`}
              >
                Code Editor
              </button>
              <button
                type="button"
                onClick={() => setEditorTab('storage')}
                className={`px-3 py-2 text-xs font-medium border-b-2 cursor-pointer ${
                  editorTab === 'storage'
                    ? 'border-[var(--sw-accent)] text-[var(--sw-ink)]'
                    : 'border-transparent text-[var(--sw-ink-muted)]'
                }`}
              >
                GM_* Storage Inspector ({editingScript.gmValues.length})
              </button>
            </div>

            <div className="flex-1 overflow-y-auto p-4">
              {editorTab === 'code' ? (
                <div className="grid grid-cols-1 lg:grid-cols-[1fr_240px] gap-4">
                  <textarea
                    value={codeDraft}
                    onChange={(e) => setCodeDraft(e.target.value)}
                    spellCheck={false}
                    rows={18}
                    className="w-full p-3 rounded-lg border border-[var(--sw-border)] bg-[var(--sw-canvas)] font-mono text-xs leading-6 text-[var(--sw-ink)] focus:outline-none"
                  />
                  <div className="space-y-3 text-xs rounded-lg border border-[var(--sw-border-subtle)] bg-[var(--sw-canvas)] p-3">
                    <div className="font-semibold text-[var(--sw-ink)]">Parsed Directives</div>
                    <dl className="space-y-2">
                      <div>
                        <dt className="text-[10px] font-mono text-[var(--sw-ink-muted)]">@name</dt>
                        <dd className="text-[var(--sw-ink)] font-medium">{parsedMeta.name}</dd>
                      </div>
                      <div>
                        <dt className="text-[10px] font-mono text-[var(--sw-ink-muted)]">@version</dt>
                        <dd className="font-mono text-[var(--sw-ink)]">{parsedMeta.version}</dd>
                      </div>
                      <div>
                        <dt className="text-[10px] font-mono text-[var(--sw-ink-muted)]">@match</dt>
                        <dd className="font-mono text-[11px] text-[var(--sw-ink)] break-all">
                          {parsedMeta.matches.join('\n') || '—'}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-[10px] font-mono text-[var(--sw-ink-muted)]">@exclude</dt>
                        <dd className="font-mono text-[11px] text-[var(--sw-ink)] break-all">
                          {parsedMeta.excludes.join('\n') || '—'}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-[10px] font-mono text-[var(--sw-ink-muted)]">@grant</dt>
                        <dd className="font-mono text-[11px] text-[var(--sw-ink)] break-all">
                          {parsedMeta.grants.join(', ') || 'none'}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-[10px] font-mono text-[var(--sw-ink-muted)]">@connect</dt>
                        <dd className="font-mono text-[11px] text-[var(--sw-ink)] break-all">
                          {parsedMeta.connects.join(', ') || '—'}
                        </dd>
                      </div>
                    </dl>
                  </div>
                </div>
              ) : (
                <div className="space-y-4">
                  <div className="flex flex-col sm:flex-row gap-2">
                    <input
                      type="text"
                      value={gmKey}
                      onChange={(e) => setGmKey(e.target.value)}
                      placeholder="key (e.g. enabled)"
                      className="sm:w-56 px-3 py-1.5 rounded-lg text-xs font-mono border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
                    />
                    <input
                      type="text"
                      value={gmVal}
                      onChange={(e) => setGmVal(e.target.value)}
                      placeholder="value (JSON or string)"
                      className="flex-1 px-3 py-1.5 rounded-lg text-xs font-mono border border-[var(--sw-border)] bg-[var(--sw-canvas)] text-[var(--sw-ink)]"
                    />
                    <button
                      type="button"
                      onClick={() => void handleUpsertGm()}
                      className="px-3 py-1.5 rounded-lg text-xs font-medium bg-[var(--sw-accent)] text-white cursor-pointer"
                    >
                      Save Key
                    </button>
                    <button
                      type="button"
                      onClick={() => void sieveWireBridge.extensions.clearGmValues(editingScript.id)}
                      className="px-3 py-1.5 rounded-lg text-xs font-medium text-red-600 dark:text-red-400 border border-red-500/30 cursor-pointer"
                    >
                      Clear All
                    </button>
                  </div>

                  <div className="rounded-lg border border-[var(--sw-border)] overflow-x-auto">
                    <table className="w-full text-xs font-mono border-collapse">
                      <thead>
                        <tr className="bg-[var(--sw-surface-muted)] border-b border-[var(--sw-border-subtle)] text-[11px] text-[var(--sw-ink-muted)]">
                          <th className="py-2 px-3 text-start">name</th>
                          <th className="py-2 px-3 text-start">key</th>
                          <th className="py-2 px-3 text-start">val</th>
                          <th className="py-2 px-3 text-end">Action</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[var(--sw-border-subtle)]">
                        {editingScript.gmValues.length === 0 ? (
                          <tr>
                            <td colSpan={4} className="py-6 text-center text-[var(--sw-ink-muted)] font-sans">
                              No gm_values rows stored for this userscript.
                            </td>
                          </tr>
                        ) : (
                          editingScript.gmValues.map((row) => (
                            <tr key={row.key}>
                              <td className="py-2 px-3 text-[var(--sw-ink-muted)]">{editingScript.name}</td>
                              <td className="py-2 px-3 font-semibold text-[var(--sw-ink)]">{row.key}</td>
                              <td className="py-2 px-3 text-[var(--sw-ink)] break-all">{row.val}</td>
                              <td className="py-2 px-3 text-end">
                                <button
                                  type="button"
                                  onClick={() => void sieveWireBridge.extensions.deleteGmValue(editingScript.id, row.key)}
                                  className="text-red-500 hover:underline cursor-pointer"
                                >
                                  Delete
                                </button>
                              </td>
                            </tr>
                          ))
                        )}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </div>

            <div className="flex items-center justify-end gap-2 px-5 py-3 border-t border-[var(--sw-border-subtle)] bg-[var(--sw-surface-muted)]">
              <button
                type="button"
                onClick={() => setEditingId(null)}
                className="px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] bg-[var(--sw-surface)] text-[var(--sw-ink)] cursor-pointer"
              >
                Close
              </button>
              {editorTab === 'code' && (
                <button
                  type="button"
                  onClick={() => void handleSaveCode()}
                  className="px-4 py-1.5 rounded-lg text-xs font-medium bg-[var(--sw-accent)] text-white cursor-pointer"
                >
                  Save Script
                </button>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Install Modal */}
      {installOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/55 backdrop-blur-[1px]">
          <div className="w-full max-w-xl rounded-xl border border-[var(--sw-border)] bg-[var(--sw-surface)] shadow-2xl overflow-hidden">
            <div className="p-5 space-y-3">
              <h3 className="text-base font-semibold text-[var(--sw-ink)]">Install Userscript</h3>
              <p className="text-xs text-[var(--sw-ink-muted)]">
                Paste an HTTPS `.user.js` URL or full userscript source code below.
              </p>
              <textarea
                value={installSource}
                onChange={(e) => setInstallSource(e.target.value)}
                rows={10}
                spellCheck={false}
                className="w-full p-3 rounded-lg border border-[var(--sw-border)] bg-[var(--sw-canvas)] font-mono text-xs text-[var(--sw-ink)]"
              />
            </div>
            <div className="flex justify-end gap-2 px-5 py-3 border-t border-[var(--sw-border-subtle)] bg-[var(--sw-surface-muted)]">
              <button
                type="button"
                onClick={() => setInstallOpen(false)}
                className="px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--sw-border)] bg-[var(--sw-surface)] text-[var(--sw-ink)] cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => void handleInstall()}
                className="px-4 py-1.5 rounded-lg text-xs font-medium bg-[var(--sw-accent)] text-white cursor-pointer"
              >
                Install
              </button>
            </div>
          </div>
        </div>
      )}

      <ConfirmDialog
        open={deleteTarget !== null}
        title={`Remove "${deleteTarget?.name ?? ''}"?`}
        description="Deletes this userscript and its local gm_values storage entries."
        confirmLabel="Delete"
        destructive
        onCancel={() => setDeleteTarget(null)}
        onConfirm={() => {
          if (deleteTarget) {
            void sieveWireBridge.extensions.deleteUserscript(deleteTarget.id);
          }
          setDeleteTarget(null);
        }}
      />
    </div>
  );
}

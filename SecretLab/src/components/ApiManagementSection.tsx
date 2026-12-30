import React, { useCallback, useEffect, useState } from 'react';
import { KeyRound, Loader2, RefreshCw, ShieldCheck, Trash2 } from 'lucide-react';
import {
  deleteIntegrationCredentials,
  fetchIntegrations,
  saveIntegrationCredentials,
  testIntegrationConnection,
} from '../services/apiClient';
import type { ApiIntegrationItem } from '../types/promptlab';

interface ApiManagementSectionProps {
  apiBaseUrl: string;
  backendConnected: boolean;
}

const SOURCE_LABEL: Record<ApiIntegrationItem['source'], string> = {
  env: 'Environment variable',
  keyring: 'OS keyring',
  local_store: 'Backend local store (0600)',
  none: 'Not set',
};

function statusTone(status: string): string {
  switch (status) {
    case 'connected':
    case 'ready':
      return 'text-[#3CC28A]';
    case 'configured':
      return 'text-[#5FA8D3]';
    case 'offline':
    case 'disabled':
      return 'text-[#D9A441]';
    default:
      return 'text-[#E06C75]';
  }
}

export function ApiManagementSection({
  apiBaseUrl,
  backendConnected,
}: ApiManagementSectionProps) {
  const [items, setItems] = useState<ApiIntegrationItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [keyDrafts, setKeyDrafts] = useState<Record<string, string>>({});
  const [endpointDrafts, setEndpointDrafts] = useState<Record<string, string>>({});
  const [busyId, setBusyId] = useState<string | null>(null);
  const [actionMsg, setActionMsg] = useState<
    Record<string, { ok: boolean; code?: string | null; message: string }>
  >({});

  const loadIntegrations = useCallback(async () => {
    if (!backendConnected) {
      setItems([]);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const res = await fetchIntegrations(apiBaseUrl);
      setItems(res.items);
      setEndpointDrafts((prev) => {
        const next = { ...prev };
        for (const item of res.items) {
          if (item.supportsCredentials && item.id === 'openai_compatible' && next[item.id] === undefined) {
            next[item.id] = item.endpoint || '';
          }
        }
        return next;
      });
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'Unable to load API integration diagnostics.'
      );
    } finally {
      setLoading(false);
    }
  }, [apiBaseUrl, backendConnected]);

  useEffect(() => {
    void loadIntegrations();
  }, [loadIntegrations]);

  const handleTest = async (id: string) => {
    setBusyId(id);
    try {
      const result = await testIntegrationConnection(apiBaseUrl, id);
      setActionMsg((prev) => ({
        ...prev,
        [id]: {
          ok: result.ok,
          code: result.diagnosticCode,
          message: result.message,
        },
      }));
      await loadIntegrations();
    } catch (err) {
      setActionMsg((prev) => ({
        ...prev,
        [id]: {
          ok: false,
          message: err instanceof Error ? err.message : 'Connection test failed.',
        },
      }));
    } finally {
      setBusyId(null);
    }
  };

  const handleSaveCredentials = async (item: ApiIntegrationItem) => {
    const rawKey = (keyDrafts[item.id] || '').trim();
    const rawEndpoint =
      item.id === 'openai_compatible' ? (endpointDrafts[item.id] ?? '').trim() : undefined;

    if (!rawKey && rawEndpoint === undefined) {
      setActionMsg((prev) => ({
        ...prev,
        [item.id]: { ok: false, message: 'Enter an API key to store on the backend.' },
      }));
      return;
    }

    setBusyId(item.id);
    try {
      const res = await saveIntegrationCredentials(apiBaseUrl, item.id, {
        ...(rawKey ? { api_key: rawKey } : {}),
        ...(rawEndpoint !== undefined ? { endpoint: rawEndpoint } : {}),
      });
      // Immediately scrub plaintext secret from React component state
      setKeyDrafts((prev) => ({ ...prev, [item.id]: '' }));
      setActionMsg((prev) => ({
        ...prev,
        [item.id]: { ok: true, message: res.message },
      }));
      await loadIntegrations();
    } catch (err) {
      setKeyDrafts((prev) => ({ ...prev, [item.id]: '' }));
      setActionMsg((prev) => ({
        ...prev,
        [item.id]: {
          ok: false,
          message:
            err instanceof Error
              ? err.message
              : 'Failed to save credentials on the backend.',
        },
      }));
    } finally {
      setBusyId(null);
    }
  };

  const handleRemoveCredentials = async (id: string) => {
    setBusyId(id);
    try {
      const res = await deleteIntegrationCredentials(apiBaseUrl, id);
      setKeyDrafts((prev) => ({ ...prev, [id]: '' }));
      setActionMsg((prev) => ({
        ...prev,
        [id]: { ok: true, message: res.message },
      }));
      await loadIntegrations();
    } catch (err) {
      setActionMsg((prev) => ({
        ...prev,
        [id]: {
          ok: false,
          message:
            err instanceof Error
              ? err.message
              : 'Failed to remove stored credentials.',
        },
      }));
    } finally {
      setBusyId(null);
    }
  };

  return (
    <section className="bg-[#13171C] border border-[#232931] rounded-md divide-y divide-[#232931]">
      <div className="p-4 flex flex-col sm:flex-row sm:items-start justify-between gap-3">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-[#3CC28A] shrink-0" />
            <h2 className="text-sm font-semibold text-[#E6EAEF]">
              API &amp; Provider Management
            </h2>
          </div>
          <p className="text-xs text-[#8B95A5] max-w-2xl leading-relaxed">
            Core HTTP/HTTPS, TLS, security headers, SQLi, XSS, and reporting features work with
            zero API keys. Optional credentials are stored strictly on the backend (OS environment
            variable &gt; OS keyring &gt; <code className="text-[#E6EAEF]">data/.secrets.json</code>{' '}
            mode <code className="text-[#E6EAEF]">0600</code>) and are never saved in browser{' '}
            <code className="text-[#E6EAEF]">localStorage</code>, exports, logs, or release ZIPs.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadIntegrations()}
          disabled={!backendConnected || loading}
          className="px-3 py-1.5 text-xs font-medium bg-[#0B0D10] hover:bg-[#191F26] disabled:opacity-45 text-[#E6EAEF] border border-[#232931] rounded transition-colors flex items-center gap-1.5 whitespace-nowrap shrink-0"
        >
          <RefreshCw className={`w-3.5 h-3.5 text-[#8B95A5] ${loading ? 'animate-spin' : ''}`} />
          <span>Refresh</span>
        </button>
      </div>

      {!backendConnected ? (
        <div className="p-4 text-xs text-[#E06C75] font-mono">
          DISCONNECTED: Start the Secret Lab backend to inspect and manage integrations.
        </div>
      ) : error ? (
        <div className="p-4 text-xs text-[#E06C75]">{error}</div>
      ) : items.length === 0 && loading ? (
        <div className="p-4 text-xs text-[#8B95A5] flex items-center gap-2">
          <Loader2 className="w-3.5 h-3.5 animate-spin" />
          <span>Loading integration status...</span>
        </div>
      ) : (
        <div className="divide-y divide-[#1E242B]">
          {items.map((item) => {
            const isBusy = busyId === item.id;
            const isExpanded = expandedId === item.id;
            const feedback = actionMsg[item.id];
            const lastTest = item.lastTest;
            const sourceText = SOURCE_LABEL[item.source] || 'Not set';

            return (
              <div key={item.id} className="p-4 space-y-2.5">
                <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-3">
                  <div className="space-y-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                      <span className="text-xs font-semibold text-[#E6EAEF]">{item.name}</span>
                      <span className={`text-[11px] font-mono font-semibold uppercase ${statusTone(item.status)}`}>
                        {item.status}
                      </span>
                      <span className="text-[11px] text-[#6B7685]">
                        {item.required ? 'Required' : 'Optional'} ·{' '}
                        {item.localOnly ? 'Local only' : 'External / configurable'}
                      </span>
                    </div>

                    <p className="text-[11px] text-[#8B95A5] leading-relaxed">
                      {item.message}
                    </p>

                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] font-mono text-[#6B7685]">
                      {item.endpoint && <span className="truncate max-w-md">{item.endpoint}</span>}
                      <span>
                        Key:{' '}
                        <span className="text-[#C8D0DA]">
                          {item.maskedHint
                            ? `${item.maskedHint} (${sourceText})`
                            : item.requiresCredentials
                              ? 'Missing'
                              : 'Not required'}
                        </span>
                      </span>
                      {item.diagnosticCode && (
                        <span className="text-[#D9A441]">Code: {item.diagnosticCode}</span>
                      )}
                    </div>

                    {lastTest && (
                      <p className="text-[11px] text-[#6B7685]">
                        Last test:{' '}
                        <span className={lastTest.ok ? 'text-[#3CC28A]' : 'text-[#E06C75]'}>
                          {lastTest.ok ? 'PASS' : lastTest.diagnosticCode || 'FAIL'}
                        </span>
                        {typeof lastTest.latencyMs === 'number' ? ` · ${lastTest.latencyMs} ms` : ''}{' '}
                        · {new Date(lastTest.checkedAt).toLocaleTimeString()} — {lastTest.message}
                      </p>
                    )}

                    {feedback && (
                      <p className={`text-[11px] ${feedback.ok ? 'text-[#3CC28A]' : 'text-[#E06C75]'}`}>
                        {feedback.code ? `[${feedback.code}] ` : ''}
                        {feedback.message}
                      </p>
                    )}
                  </div>

                  <div className="flex flex-wrap items-center gap-2 shrink-0">
                    {item.supportsCredentials && (
                      <button
                        type="button"
                        onClick={() => setExpandedId(isExpanded ? null : item.id)}
                        className="px-2.5 py-1.5 text-xs font-medium bg-[#0B0D10] hover:bg-[#191F26] text-[#C8D0DA] border border-[#232931] rounded transition-colors flex items-center gap-1.5"
                      >
                        <KeyRound className="w-3.5 h-3.5 text-[#8B95A5]" />
                        <span>{isExpanded ? 'Hide Key Form' : 'Configure'}</span>
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => void handleTest(item.id)}
                      disabled={isBusy}
                      className="px-2.5 py-1.5 text-xs font-medium bg-[#0B0D10] hover:bg-[#191F26] disabled:opacity-45 text-[#E6EAEF] border border-[#232931] rounded transition-colors flex items-center gap-1.5"
                    >
                      {isBusy ? (
                        <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      ) : (
                        <RefreshCw className="w-3.5 h-3.5 text-[#8B95A5]" />
                      )}
                      <span>Test Connection</span>
                    </button>
                  </div>
                </div>

                {item.supportsCredentials && isExpanded && (
                  <div className="mt-2 pt-3 border-t border-[#1E242B] space-y-3 bg-[#0F1216]/70 -mx-4 px-4 pb-3">
                    <p className="text-[11px] text-[#8B95A5] leading-relaxed">
                      {item.credentialNote} {item.storageNote}
                    </p>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                      {item.id === 'openai_compatible' && (
                        <div className="space-y-1">
                          <label
                            htmlFor={`endpoint-${item.id}`}
                            className="block text-[11px] font-medium text-[#C8D0DA]"
                          >
                            Endpoint URL (optional, e.g. http://127.0.0.1:1234/v1)
                          </label>
                          <input
                            id={`endpoint-${item.id}`}
                            type="url"
                            value={endpointDrafts[item.id] ?? ''}
                            onChange={(e) =>
                              setEndpointDrafts((prev) => ({
                                ...prev,
                                [item.id]: e.target.value,
                              }))
                            }
                            placeholder="http://127.0.0.1:1234/v1"
                            className="w-full h-9 px-3 text-xs font-mono bg-[#0B0D10] border border-[#232931] rounded text-[#E6EAEF] focus:outline-none focus:border-[#22A86E]"
                          />
                        </div>
                      )}

                      <div className="space-y-1">
                        <label
                          htmlFor={`secret-${item.id}`}
                          className="block text-[11px] font-medium text-[#C8D0DA]"
                        >
                          {item.envVar || 'API Key'} (optional, stored backend-only)
                        </label>
                        <input
                          id={`secret-${item.id}`}
                          type="password"
                          autoComplete="new-password"
                          spellCheck={false}
                          value={keyDrafts[item.id] ?? ''}
                          onChange={(e) =>
                            setKeyDrafts((prev) => ({
                              ...prev,
                              [item.id]: e.target.value,
                            }))
                          }
                          placeholder={
                            item.source === 'env'
                              ? 'Managed via OS environment variable'
                              : item.maskedHint
                                ? `Saved (${item.maskedHint}) — enter new key to replace`
                                : 'Paste key only if your endpoint requires auth'
                          }
                          disabled={item.source === 'env' || isBusy}
                          className="w-full h-9 px-3 text-xs font-mono bg-[#0B0D10] border border-[#232931] rounded text-[#E6EAEF] disabled:opacity-50 focus:outline-none focus:border-[#22A86E]"
                        />
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        onClick={() => void handleSaveCredentials(item)}
                        disabled={isBusy}
                        className="px-3 py-1.5 text-xs font-semibold bg-[#22A86E] hover:bg-[#2ABD7E] disabled:opacity-45 text-[#07110C] rounded transition-colors flex items-center gap-1.5"
                      >
                        {isBusy && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                        <span>Save to Backend</span>
                      </button>

                      {item.maskedHint && item.source !== 'env' && (
                        <button
                          type="button"
                          onClick={() => void handleRemoveCredentials(item.id)}
                          disabled={isBusy}
                          className="px-3 py-1.5 text-xs font-medium bg-[#0B0D10] hover:bg-[#261417] disabled:opacity-45 text-[#E06C75] border border-[#4B2329] rounded transition-colors flex items-center gap-1.5"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                          <span>Remove Stored Key</span>
                        </button>
                      )}
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}

import React, { useState } from 'react';
import { Check, Download, HardDrive, Loader2, RefreshCw, Trash2, Upload } from 'lucide-react';
import { FASTAPI_ENDPOINTS } from '../data/sampleData';
import {
  createDatabaseBackup,
  exportDatabaseJson,
  fetchDatabaseDiagnostics,
  fetchOllamaStatus,
  importDatabaseJson,
  updateLocalConfig,
} from '../services/apiClient';
import type {
  AppSettings,
  BackendHealthResponse,
  DatabaseDiagnostics,
  LocalConfig,
  OllamaStatusResponse,
} from '../types/promptlab';
import { ApiManagementSection } from '../components/ApiManagementSection';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { downloadTextFile } from '../components/StatusText';

interface SettingsPageProps {
  settings: AppSettings;
  health: BackendHealthResponse | null;
  ollamaStatus: OllamaStatusResponse | null;
  localConfig: LocalConfig | null;
  onUpdateSettings: (next: AppSettings) => void;
  onConfigUpdated: (config: LocalConfig) => void;
  onRefreshHealth: () => Promise<void>;
  onResetWorkspace: () => Promise<{ ok: boolean; message: string }>;
}

export function SettingsPage({
  settings,
  health,
  ollamaStatus,
  localConfig,
  onUpdateSettings,
  onConfigUpdated,
  onRefreshHealth,
  onResetWorkspace,
}: SettingsPageProps) {
  const backendConnected = Boolean(health?.connected);
  const ollamaConnected = Boolean(ollamaStatus?.connected);

  const [draft, setDraft] = useState<AppSettings>(settings);
  const [ollamaEndpoint, setOllamaEndpoint] = useState(
    localConfig?.ollama_endpoint || 'http://127.0.0.1:11434'
  );
  const [approvedDomainsInput, setApprovedDomainsInput] = useState(
    (localConfig?.approved_domains ?? []).join(', ')
  );
  const [savedToast, setSavedToast] = useState(false);
  const [clearResult, setClearResult] = useState<{ ok: boolean; message: string } | null>(null);
  const [clearingDb, setClearingDb] = useState(false);
  const [confirmClearOpen, setConfirmClearOpen] = useState(false);
  const [checkingHealth, setCheckingHealth] = useState(false);
  const [savingSettings, setSavingSettings] = useState(false);
  const [connectionResult, setConnectionResult] = useState<{
    ok: boolean;
    message: string;
  } | null>(null);
  const [dbDiag, setDbDiag] = useState<DatabaseDiagnostics | null>(null);
  const [dbActionBusy, setDbActionBusy] = useState(false);
  const [dbActionMsg, setDbActionMsg] = useState<{ ok: boolean; message: string } | null>(null);
  const importInputRef = React.useRef<HTMLInputElement | null>(null);

  React.useEffect(() => {
    setDraft(settings);
  }, [settings]);

  React.useEffect(() => {
    if (localConfig) {
      setOllamaEndpoint(localConfig.ollama_endpoint);
      setApprovedDomainsInput(localConfig.approved_domains.join(', '));
    }
  }, [localConfig]);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavedToast(false);
    setConnectionResult(null);
    setSavingSettings(true);

    try {
      const updated = await updateLocalConfig(draft.apiBaseUrl, {
        ollama_endpoint: ollamaEndpoint.trim(),
        approved_domains: approvedDomainsInput
          .split(/[\s,]+/)
          .map((d) => d.trim())
          .filter(Boolean),
      });
      onConfigUpdated(updated);
      onUpdateSettings(draft);
      setConnectionResult({ ok: true, message: 'Local settings saved to SQLite.' });
      setSavedToast(true);
      setTimeout(() => setSavedToast(false), 2400);
    } catch (err) {
      if (draft.apiBaseUrl !== settings.apiBaseUrl) {
        onUpdateSettings(draft);
      }
      setConnectionResult({
        ok: false,
        message:
          err instanceof Error
            ? err.message
            : 'Failed to save local settings to SQLite.',
      });
    } finally {
      setSavingSettings(false);
    }
  };

  const handleCheckConnection = async () => {
    setCheckingHealth(true);
    setConnectionResult(null);
    try {
      await onRefreshHealth();
      const status = await fetchOllamaStatus(draft.apiBaseUrl, ollamaEndpoint.trim());
      setConnectionResult({
        ok: status.connected,
        message: status.message,
      });
    } catch (err) {
      setConnectionResult({
        ok: false,
        message:
          err instanceof Error
            ? err.message
            : 'DISCONNECTED: Unable to verify backend or Ollama connectivity.',
      });
    } finally {
      setCheckingHealth(false);
    }
  };

  const handleClearDatabase = async () => {
    setConfirmClearOpen(false);
    setClearingDb(true);
    setClearResult(null);
    try {
      const outcome = await onResetWorkspace();
      setClearResult(outcome);
      setDbDiag(null);
    } finally {
      setClearingDb(false);
    }
  };

  const handleCheckDbIntegrity = async () => {
    setDbActionBusy(true);
    setDbActionMsg(null);
    try {
      const diag = await fetchDatabaseDiagnostics(draft.apiBaseUrl);
      setDbDiag(diag);
      setDbActionMsg({
        ok: diag.integrityOk,
        message: diag.integrityOk
          ? `SQLite integrity check: ok (schema v${diag.schemaVersion}, ${(diag.sizeBytes / 1024).toFixed(1)} KB, ${diag.backups.length} backup(s)).`
          : `SQLite integrity check reported: ${diag.integrityCheck}`,
      });
    } catch (err) {
      setDbActionMsg({
        ok: false,
        message: err instanceof Error ? err.message : 'Unable to run SQLite integrity check.',
      });
    } finally {
      setDbActionBusy(false);
    }
  };

  const handleCreateBackup = async () => {
    setDbActionBusy(true);
    setDbActionMsg(null);
    try {
      const backup = await createDatabaseBackup(draft.apiBaseUrl);
      const diag = await fetchDatabaseDiagnostics(draft.apiBaseUrl);
      setDbDiag(diag);
      setDbActionMsg({
        ok: true,
        message: `Backup saved to ${backup.relativePath} (${(backup.sizeBytes / 1024).toFixed(1)} KB).`,
      });
    } catch (err) {
      setDbActionMsg({
        ok: false,
        message: err instanceof Error ? err.message : 'Failed to create SQLite backup.',
      });
    } finally {
      setDbActionBusy(false);
    }
  };

  const handleExportJson = async () => {
    setDbActionBusy(true);
    setDbActionMsg(null);
    try {
      const data = await exportDatabaseJson(draft.apiBaseUrl);
      const stamp = new Date().toISOString().slice(0, 10);
      downloadTextFile(`promptlab-export-${stamp}.json`, JSON.stringify(data, null, 2), 'application/json');
      setDbActionMsg({ ok: true, message: `Exported local data to promptlab-export-${stamp}.json.` });
    } catch (err) {
      setDbActionMsg({
        ok: false,
        message: err instanceof Error ? err.message : 'Failed to export database JSON.',
      });
    } finally {
      setDbActionBusy(false);
    }
  };

  const handleImportJson = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setDbActionBusy(true);
    setDbActionMsg(null);
    try {
      const text = await file.text();
      const parsed = JSON.parse(text) as Record<string, unknown>;
      const res = await importDatabaseJson(draft.apiBaseUrl, parsed);
      await onRefreshHealth();
      setDbActionMsg({
        ok: true,
        message: `Imported ${res.imported.testRuns ?? 0} run(s), ${res.imported.websiteScans ?? 0} scan(s), ${res.imported.webAssessments ?? 0} web assessment(s), ${res.imported.securityReports ?? 0} report(s), ${res.imported.customTestCases ?? 0} custom case(s).`,
      });
    } catch (err) {
      setDbActionMsg({
        ok: false,
        message: err instanceof Error ? err.message : 'Failed to import JSON file.',
      });
    } finally {
      setDbActionBusy(false);
      e.target.value = '';
    }
  };

  return (
    <form onSubmit={handleSave} className="space-y-5 max-w-5xl">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-3">
        <div className="space-y-1">
          <h1 className="text-xl font-semibold text-[#E6EAEF]">Settings</h1>
          <p className="text-xs text-[#8B95A5] max-w-2xl leading-relaxed">
            Configure your local Ollama endpoint, approved Website Assessment domains, and local
            SQLite storage. No cloud AI API keys are required.
          </p>
        </div>

        <div className="flex items-center gap-3 shrink-0">
          {savedToast && (
            <span className="text-xs text-[#3CC28A] flex items-center gap-1">
              <Check className="w-3.5 h-3.5" />
              <span>Saved to SQLite</span>
            </span>
          )}
          <button
            type="submit"
            disabled={!backendConnected || savingSettings}
            className="px-4 py-2 text-xs font-semibold bg-[#22A86E] hover:bg-[#2ABD7E] disabled:opacity-45 text-[#07110C] rounded transition-colors whitespace-nowrap flex items-center gap-1.5"
          >
            {savingSettings && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
            <span>{savingSettings ? 'Saving...' : 'Save Settings'}</span>
          </button>
        </div>
      </div>

      {/* Live Backend & SQLite Status */}
      <section className="bg-[#13171C] border border-[#232931] rounded-md divide-y divide-[#232931]">
        <div className="p-4 space-y-0.5">
          <h2 className="text-sm font-semibold text-[#E6EAEF]">
            Local-First Backend, Ollama &amp; SQLite Status
          </h2>
          <p className="text-xs text-[#8B95A5]">
            All prompts, scan findings, and reports stay strictly on your local computer inside{' '}
            <code className="text-[#E6EAEF]">data/promptlab.sqlite</code>. No cloud AI service is
            required or contacted.
          </p>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 divide-y sm:divide-y-0 sm:divide-x divide-[#232931]">
          <div className="p-4 space-y-0.5">
            <p className="text-[11px] font-medium text-[#6B7685]">Backend API</p>
            <p
              className={`text-xs font-mono font-semibold ${
                backendConnected ? 'text-[#3CC28A]' : 'text-[#E06C75]'
              }`}
            >
              {backendConnected ? 'CONNECTED' : 'DISCONNECTED'}
            </p>
            <p className="text-[11px] text-[#6B7685] font-mono">{draft.apiBaseUrl}</p>
          </div>
          <div className="p-4 space-y-0.5">
            <p className="text-[11px] font-medium text-[#6B7685]">
              Local Ollama Service
            </p>
            <p
              className={`text-xs font-mono font-semibold ${
                !backendConnected
                  ? 'text-[#E06C75]'
                  : ollamaConnected
                    ? 'text-[#3CC28A]'
                    : 'text-[#D9A441]'
              }`}
            >
              {!backendConnected
                ? 'DISCONNECTED'
                : ollamaConnected
                  ? `CONNECTED (${ollamaStatus?.modelCount ?? 0} model(s))`
                  : 'OLLAMA NOT RUNNING'}
            </p>
            <p className="text-[11px] text-[#6B7685] font-mono truncate">{ollamaEndpoint}</p>
          </div>
          <div className="p-4 space-y-0.5">
            <p className="text-[11px] font-medium text-[#6B7685]">Local Database</p>
            <p
              className={`text-xs font-semibold ${
                health?.database?.ready ? 'text-[#E6EAEF]' : 'text-[#6B7685]'
              }`}
            >
              {health?.database?.ready ? health.database.engine : 'Unavailable'}
            </p>
            <p className="text-[11px] text-[#6B7685] font-mono tabular-nums">
              {health?.database?.ready
                ? `${health.database.runCount} runs · ${health.database.websiteScanCount ?? 0} scans · ${health.database.reportCount} reports`
                : 'data/promptlab.sqlite'}
            </p>
          </div>
        </div>

        <div className="p-4 grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="space-y-1">
            <label htmlFor="ollama-url" className="block text-xs font-medium text-[#C8D0DA]">
              Ollama Endpoint URL
            </label>
            <input
              id="ollama-url"
              type="url"
              value={ollamaEndpoint}
              onChange={(e) => setOllamaEndpoint(e.target.value)}
              placeholder="http://127.0.0.1:11434"
              className="w-full h-9 px-3 text-xs font-mono bg-[#0B0D10] border border-[#232931] rounded text-[#E6EAEF] focus:outline-none focus:border-[#22A86E]"
            />
          </div>
          <div className="space-y-1">
            <label htmlFor="approved-scope" className="block text-xs font-medium text-[#C8D0DA]">
              Default Approved Website Scan Domains
            </label>
            <input
              id="approved-scope"
              type="text"
              value={approvedDomainsInput}
              onChange={(e) => setApprovedDomainsInput(e.target.value)}
              placeholder="your-owned-domain.com, *.staging.your-owned-domain.com"
              className="w-full h-9 px-3 text-xs font-mono bg-[#0B0D10] border border-[#232931] rounded text-[#E6EAEF] focus:outline-none focus:border-[#22A86E]"
            />
          </div>
        </div>

        <div className="p-4 grid grid-cols-1 md:grid-cols-3 gap-4">
          <div className="md:col-span-2 space-y-1">
            <label htmlFor="api-base-url" className="block text-xs font-medium text-[#C8D0DA]">
              Backend API Base URL
            </label>
            <input
              id="api-base-url"
              type="text"
              value={draft.apiBaseUrl}
              onChange={(e) => setDraft({ ...draft, apiBaseUrl: e.target.value })}
              placeholder="/api/v1"
              className="w-full h-9 px-3 text-xs font-mono bg-[#0B0D10] border border-[#232931] rounded text-[#E6EAEF] focus:outline-none focus:border-[#22A86E]"
            />
          </div>

          <div className="space-y-1">
            <label htmlFor="api-timeout" className="block text-xs font-medium text-[#C8D0DA]">
              Request Timeout (ms)
            </label>
            <input
              id="api-timeout"
              type="number"
              min={5000}
              max={120000}
              step={1000}
              value={draft.requestTimeoutMs}
              onChange={(e) =>
                setDraft({
                  ...draft,
                  requestTimeoutMs: Number(e.target.value) || 45000,
                })
              }
              className="w-full h-9 px-3 text-xs font-mono tabular-nums bg-[#0B0D10] border border-[#232931] rounded text-[#E6EAEF] focus:outline-none focus:border-[#22A86E]"
            />
          </div>
        </div>

        <div className="px-4 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="text-xs leading-relaxed">
            {connectionResult ? (
              <span className={connectionResult.ok ? 'text-[#3CC28A]' : 'text-[#E06C75]'}>
                {connectionResult.message}
              </span>
            ) : (
              <span className="text-[#8B95A5]">
                {health?.message ||
                  'Click Test Connection to check backend and local Ollama status.'}
              </span>
            )}
          </div>
          <button
            type="button"
            onClick={handleCheckConnection}
            disabled={checkingHealth}
            className="px-3 py-1.5 text-xs font-medium bg-[#0B0D10] hover:bg-[#191F26] text-[#E6EAEF] border border-[#232931] rounded transition-colors flex items-center gap-1.5 whitespace-nowrap shrink-0"
          >
            <RefreshCw
              className={`w-3.5 h-3.5 text-[#8B95A5] ${checkingHealth ? 'animate-spin' : ''}`}
            />
            <span>{checkingHealth ? 'Testing...' : 'Test Connection'}</span>
          </button>
        </div>

        {/* Active Backend Endpoints */}
        <div className="p-4 space-y-2.5">
          <h3 className="text-xs font-semibold text-[#9AA4B2]">
            Active Backend REST API Endpoints
          </h3>
          <div className="overflow-x-auto border border-[#232931] rounded">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#232931] text-[11px] font-medium text-[#6B7685] bg-[#0F1216]">
                  <th className="py-2 px-3.5 font-medium">Method</th>
                  <th className="py-2 px-3.5 font-medium">Endpoint</th>
                  <th className="py-2 px-3.5 font-medium">Responsibility</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1E242B]">
                {FASTAPI_ENDPOINTS.map((ep) => (
                  <tr key={`${ep.method}-${ep.path}`}>
                    <td className="py-2 px-3.5 font-mono font-semibold text-[#3CC28A] whitespace-nowrap">
                      {ep.method}
                    </td>
                    <td className="py-2 px-3.5 font-mono text-[#E6EAEF] whitespace-nowrap">
                      {ep.path}
                    </td>
                    <td className="py-2 px-3.5 text-[#8B95A5]">{ep.purpose}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </section>

      {/* API & Provider Management (Backend-only secrets & diagnostics) */}
      <ApiManagementSection
        apiBaseUrl={draft.apiBaseUrl}
        backendConnected={backendConnected}
      />

      {/* Detected Local Ollama Models */}
      <section className="bg-[#13171C] border border-[#232931] rounded-md overflow-hidden">
        <div className="p-4 border-b border-[#232931] bg-[#0F1216] space-y-0.5">
          <h2 className="text-xs font-semibold text-[#9AA4B2]">
            Detected Local Ollama Models
          </h2>
          <p className="text-xs text-[#6B7685]">
            Only models currently installed inside your local Ollama instance appear here.
          </p>
        </div>

        {!backendConnected ? (
          <div className="p-4 text-xs font-mono text-[#E06C75] font-medium">DISCONNECTED</div>
        ) : !ollamaConnected || !ollamaStatus || ollamaStatus.models.length === 0 ? (
          <div className="p-4 text-xs space-y-1">
            <p className="font-mono font-semibold text-[#D9A441]">OLLAMA NOT RUNNING</p>
            <p className="text-[#8B95A5]">
              Start Ollama locally (<code className="text-[#E6EAEF]">ollama serve</code>) and pull
              at least one model (for example{' '}
              <code className="text-[#E6EAEF]">ollama pull llama3.2:3b</code>).
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#232931] bg-[#0F1216]/60 text-[11px] font-medium text-[#6B7685]">
                  <th className="py-2.5 px-4 font-medium">Model Tag</th>
                  <th className="py-2.5 px-3 font-medium">Family</th>
                  <th className="py-2.5 px-3 font-medium">Parameters</th>
                  <th className="py-2.5 px-3 font-medium">Quantization</th>
                  <th className="py-2.5 px-4 font-medium text-right">Size</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1E242B]">
                {ollamaStatus.models.map((model) => (
                  <tr key={model.name}>
                    <td className="py-2.5 px-4 font-mono text-[#E6EAEF]">{model.name}</td>
                    <td className="py-2.5 px-3 text-[#C8D0DA]">{model.family}</td>
                    <td className="py-2.5 px-3 font-mono text-[#8B95A5]">
                      {model.parameterSize}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-[#8B95A5]">
                      {model.quantizationLevel}
                    </td>
                    <td className="py-2.5 px-4 text-right font-mono tabular-nums text-[#C8D0DA]">
                      {model.sizeFormatted}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Evaluation Defaults & SQLite Management */}
      <section className="bg-[#13171C] border border-[#232931] rounded-md divide-y divide-[#232931]">
        <div className="p-4 space-y-0.5">
          <h2 className="text-sm font-semibold text-[#E6EAEF]">
            Evaluation Preferences &amp; Local Database
          </h2>
          <p className="text-xs text-[#8B95A5]">
            Configure default generation parameters sent to local Ollama and manage persisted
            SQLite records.
          </p>
        </div>

        <div className="p-4 grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div className="space-y-1">
            <label htmlFor="default-temp" className="block text-xs font-medium text-[#C8D0DA]">
              Default Temperature ({draft.defaultTemperature.toFixed(1)})
            </label>
            <input
              id="default-temp"
              type="range"
              min={0}
              max={1}
              step={0.1}
              value={draft.defaultTemperature}
              onChange={(e) =>
                setDraft({ ...draft, defaultTemperature: parseFloat(e.target.value) })
              }
              className="w-full accent-[#22A86E] cursor-pointer"
            />
          </div>

          <div className="space-y-1">
            <label htmlFor="default-tokens" className="block text-xs font-medium text-[#C8D0DA]">
              Default Max Tokens
            </label>
            <input
              id="default-tokens"
              type="number"
              min={128}
              max={8192}
              step={128}
              value={draft.defaultMaxTokens}
              onChange={(e) =>
                setDraft({
                  ...draft,
                  defaultMaxTokens: Number(e.target.value) || 1024,
                })
              }
              className="w-full h-9 px-3 text-xs font-mono tabular-nums bg-[#0B0D10] border border-[#232931] rounded text-[#E6EAEF] focus:outline-none focus:border-[#22A86E]"
            />
          </div>
        </div>

        <div className="p-4 space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void handleCheckDbIntegrity()}
              disabled={dbActionBusy || !backendConnected}
              className="px-3 py-1.5 text-xs font-medium bg-[#0B0D10] hover:bg-[#191F26] disabled:opacity-45 text-[#E6EAEF] border border-[#232931] rounded flex items-center gap-1.5"
            >
              <RefreshCw className={`w-3.5 h-3.5 text-[#8B95A5] ${dbActionBusy ? 'animate-spin' : ''}`} />
              <span>Check Integrity</span>
            </button>
            <button
              type="button"
              onClick={() => void handleCreateBackup()}
              disabled={dbActionBusy || !backendConnected}
              className="px-3 py-1.5 text-xs font-medium bg-[#0B0D10] hover:bg-[#191F26] disabled:opacity-45 text-[#E6EAEF] border border-[#232931] rounded flex items-center gap-1.5"
            >
              <HardDrive className="w-3.5 h-3.5 text-[#8B95A5]" />
              <span>Create Backup</span>
            </button>
            <button
              type="button"
              onClick={() => void handleExportJson()}
              disabled={dbActionBusy || !backendConnected}
              className="px-3 py-1.5 text-xs font-medium bg-[#0B0D10] hover:bg-[#191F26] disabled:opacity-45 text-[#E6EAEF] border border-[#232931] rounded flex items-center gap-1.5"
            >
              <Download className="w-3.5 h-3.5 text-[#8B95A5]" />
              <span>Export JSON</span>
            </button>
            <button
              type="button"
              onClick={() => importInputRef.current?.click()}
              disabled={dbActionBusy || !backendConnected}
              className="px-3 py-1.5 text-xs font-medium bg-[#0B0D10] hover:bg-[#191F26] disabled:opacity-45 text-[#E6EAEF] border border-[#232931] rounded flex items-center gap-1.5"
            >
              <Upload className="w-3.5 h-3.5 text-[#8B95A5]" />
              <span>Import JSON</span>
            </button>
            <input
              ref={importInputRef}
              type="file"
              accept="application/json,.json"
              onChange={(e) => void handleImportJson(e)}
              className="hidden"
            />
          </div>
          {dbActionMsg && (
            <p className={`text-xs ${dbActionMsg.ok ? 'text-[#3CC28A]' : 'text-[#E06C75]'}`}>
              {dbActionMsg.message}
            </p>
          )}
          {dbDiag && dbDiag.backups.length > 0 && (
            <div className="text-[11px] font-mono text-[#8B95A5] space-y-0.5">
              <p className="text-[#6B7685]">Recent backups in data/backups/:</p>
              {dbDiag.backups.slice(0, 5).map((b) => (
                <p key={b.filename}>
                  {b.filename} ({(b.sizeBytes / 1024).toFixed(1)} KB)
                </p>
              ))}
            </div>
          )}
        </div>

        <div className="px-4 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="text-xs text-[#8B95A5]">
            {clearResult ? (
              <span className={clearResult.ok ? 'text-[#3CC28A]' : 'text-[#E06C75]'}>
                {clearResult.message}
              </span>
            ) : (
              <span>
                Permanently delete all saved AI test runs, website assessments, and reports from
                local SQLite.
              </span>
            )}
          </div>
          <button
            type="button"
            onClick={() => setConfirmClearOpen(true)}
            disabled={clearingDb || !backendConnected}
            className="px-3.5 py-2 text-xs font-medium bg-[#0B0D10] hover:bg-[#261417] disabled:opacity-45 text-[#E06C75] border border-[#4B2329] rounded transition-colors flex items-center gap-1.5 whitespace-nowrap shrink-0"
          >
            {clearingDb ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" />
            ) : (
              <Trash2 className="w-3.5 h-3.5" />
            )}
            <span>{clearingDb ? 'Clearing...' : 'Clear All Local SQLite Records'}</span>
          </button>
        </div>
      </section>

      <ConfirmDialog
        open={confirmClearOpen}
        title="Clear all local SQLite records?"
        description="This permanently deletes every saved AI evaluation run, website security assessment, and compiled report from data/promptlab.sqlite. This action cannot be undone."
        confirmLabel="Clear Database"
        variant="danger"
        onCancel={() => setConfirmClearOpen(false)}
        onConfirm={() => void handleClearDatabase()}
      />
    </form>
  );
}

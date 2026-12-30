import React, { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  HelpCircle,
  Loader2,
  Radar,
  ShieldAlert,
  Square,
  Trash2,
} from 'lucide-react';
import {
  deleteWebAssessment,
  fetchWebAssessmentHistory,
  fetchWebAssessmentModules,
  getWebAssessmentJob,
  startWebAssessmentJob,
  stopWebAssessmentJob,
} from '../services/apiClient';
import type {
  AppSettings,
  BackendHealthResponse,
  LocalConfig,
  WebAssessmentFinding,
  WebAssessmentJob,
  WebAssessmentModuleMeta,
  WebAssessmentRecord,
} from '../types/promptlab';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { downloadTextFile, formatShortTimestamp, SeverityText } from '../components/StatusText';

interface WebSecurityModulesPageProps {
  settings: AppSettings;
  health: BackendHealthResponse | null;
  localConfig: LocalConfig | null;
}

const CONFIDENCE_STYLES: Record<WebAssessmentFinding['confidence'], { label: string; cls: string }> = {
  confirmed: { label: 'CONFIRMED', cls: 'text-[#E06C75]' },
  potential: { label: 'POTENTIAL', cls: 'text-[#D9A441]' },
  inconclusive: { label: 'INCONCLUSIVE', cls: 'text-[#8B95A5]' },
};

export function WebSecurityModulesPage({
  settings,
  health,
  localConfig,
}: WebSecurityModulesPageProps) {
  const backendConnected = Boolean(health?.connected);
  const [modules, setModules] = useState<WebAssessmentModuleMeta[]>([]);
  const [selectedModules, setSelectedModules] = useState<string[]>([]);
  const [history, setHistory] = useState<WebAssessmentRecord[]>([]);
  const [activeRecord, setActiveRecord] = useState<WebAssessmentRecord | null>(null);
  const [confidenceFilter, setConfidenceFilter] = useState<'all' | WebAssessmentFinding['confidence']>('all');
  const [moduleFilter, setModuleFilter] = useState<string>('all');

  const [targetUrl, setTargetUrl] = useState('');
  const [approvedDomainsText, setApprovedDomainsText] = useState(
    (localConfig?.approved_domains ?? []).join(', ')
  );
  const [domainsEdited, setDomainsEdited] = useState(false);
  const [authorizedConfirmed, setAuthorizedConfirmed] = useState(false);
  const [mode, setMode] = useState<'passive' | 'active_opt_in'>('passive');
  const [activeOptIn, setActiveOptIn] = useState(false);
  const [maxRequests, setMaxRequests] = useState(12);
  const [delayMs, setDelayMs] = useState(250);

  const [activeJob, setActiveJob] = useState<WebAssessmentJob | null>(null);
  const [isStopping, setIsStopping] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [pendingDeleteId, setPendingDeleteId] = useState<string | null>(null);

  const pollTimerRef = useRef<number | null>(null);
  const isMountedRef = useRef(true);
  const isRunning = activeJob?.status === 'running';

  const clearPoll = () => {
    if (pollTimerRef.current !== null) {
      window.clearTimeout(pollTimerRef.current);
      pollTimerRef.current = null;
    }
  };

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
      clearPoll();
    };
  }, []);

  useEffect(() => {
    if (!domainsEdited && localConfig?.approved_domains) {
      setApprovedDomainsText(localConfig.approved_domains.join(', '));
    }
  }, [localConfig?.approved_domains, domainsEdited]);

  useEffect(() => {
    if (!backendConnected) return;
    let cancelled = false;
    (async () => {
      try {
        const [modRes, histRes] = await Promise.all([
          fetchWebAssessmentModules(settings.apiBaseUrl),
          fetchWebAssessmentHistory(settings.apiBaseUrl),
        ]);
        if (cancelled) return;
        setModules(modRes.items);
        setSelectedModules(modRes.items.map((m) => m.id));
        setHistory(histRes.items);
        if (histRes.items.length > 0) {
          setActiveRecord((prev) => prev ?? histRes.items[0]);
        }
      } catch (err) {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : 'Unable to load web security modules.');
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [backendConnected, settings.apiBaseUrl]);

  const toggleModule = (id: string) => {
    setSelectedModules((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
  };

  const pollJob = async (jobId: string) => {
    try {
      const latest = await getWebAssessmentJob(settings.apiBaseUrl, jobId);
      if (!isMountedRef.current) return;
      setActiveJob(latest);
      if (latest.status === 'running') {
        pollTimerRef.current = window.setTimeout(() => {
          void pollJob(jobId);
        }, 400);
        return;
      }
      setIsStopping(false);
      if (latest.result) {
        setActiveRecord(latest.result);
        setHistory((prev) =>
          prev.some((r) => r.id === latest.result!.id) ? prev : [latest.result!, ...prev]
        );
      }
      if (latest.status === 'failed') {
        setError(latest.error || 'Web application security assessment failed.');
      }
    } catch (err) {
      if (!isMountedRef.current) return;
      setIsStopping(false);
      setActiveJob(null);
      setError(err instanceof Error ? err.message : 'Lost connection while polling assessment job.');
    }
  };

  const handleStart = async (e: React.FormEvent) => {
    e.preventDefault();
    clearPoll();
    setError(null);
    setIsStopping(false);

    if (!backendConnected) {
      setError('DISCONNECTED: Secret Lab FastAPI backend is unreachable.');
      return;
    }
    const approvedDomains = approvedDomainsText
      .split(/[\s,]+/)
      .map((d) => d.trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0] ?? '')
      .filter(Boolean);
    if (!targetUrl.trim()) {
      setError('Enter a target URL before starting an assessment.');
      return;
    }
    if (approvedDomains.length === 0) {
      setError('Specify at least one approved domain in scope.');
      return;
    }
    if (!authorizedConfirmed) {
      setError('Confirm explicit authorization before starting.');
      return;
    }
    if (selectedModules.length === 0) {
      setError('Select at least one security assessment module.');
      return;
    }
    if (mode === 'active_opt_in' && !activeOptIn) {
      setError('Check the explicit opt-in box before enabling benign-marker checks.');
      return;
    }

    try {
      const job = await startWebAssessmentJob(settings.apiBaseUrl, {
        target_url: targetUrl.trim(),
        approved_domains: approvedDomains,
        authorized_confirmed: authorizedConfirmed,
        selected_modules: selectedModules,
        mode,
        active_opt_in: mode === 'active_opt_in' && activeOptIn,
        max_requests: maxRequests,
        timeout_ms: 8000,
        delay_ms: delayMs,
      });
      if (!isMountedRef.current) return;
      setActiveJob(job);
      pollTimerRef.current = window.setTimeout(() => {
        void pollJob(job.jobId);
      }, 350);
    } catch (err) {
      setActiveJob(null);
      setError(err instanceof Error ? err.message : 'Unable to start web security assessment.');
    }
  };

  const handleStop = async () => {
    if (!activeJob || activeJob.status !== 'running' || isStopping) return;
    setIsStopping(true);
    try {
      const updated = await stopWebAssessmentJob(settings.apiBaseUrl, activeJob.jobId);
      if (isMountedRef.current) setActiveJob(updated);
    } catch (err) {
      if (isMountedRef.current) {
        setIsStopping(false);
        setError(err instanceof Error ? err.message : 'Failed to stop running assessment.');
      }
    }
  };

  const handleConfirmDelete = async () => {
    if (!pendingDeleteId) return;
    const id = pendingDeleteId;
    setPendingDeleteId(null);
    try {
      await deleteWebAssessment(settings.apiBaseUrl, id);
      setHistory((prev) => prev.filter((r) => r.id !== id));
      if (activeRecord?.id === id) {
        setActiveRecord(history.find((r) => r.id !== id) ?? null);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete assessment record.');
    }
  };

  const handleExportJson = () => {
    if (!activeRecord) return;
    downloadTextFile(
      `${activeRecord.id}-${activeRecord.hostname}.json`,
      JSON.stringify(activeRecord, null, 2),
      'application/json'
    );
  };

  const filteredFindings = (activeRecord?.findings ?? []).filter((f) => {
    if (confidenceFilter !== 'all' && f.confidence !== confidenceFilter) return false;
    if (moduleFilter !== 'all' && f.module !== moduleFilter) return false;
    return true;
  });

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3 border-b border-[#232931] pb-4">
        <div>
          <h1 className="font-display text-xl font-semibold text-[#E6EAEF] tracking-tight">
            Modular Web Security Modules
          </h1>
          <p className="text-xs text-[#8B95A5] mt-1">
            Nine SSRF-protected, IP-pinned assessment modules. Passive read-only by default; zero destructive or exploit payloads.
          </p>
        </div>
        {activeRecord && (
          <button
            type="button"
            onClick={handleExportJson}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-[#13171C] hover:bg-[#191F26] text-[#C8D0DA] border border-[#232931] rounded transition-colors self-start sm:self-auto"
          >
            <Download className="w-3.5 h-3.5" />
            Export JSON
          </button>
        )}
      </div>

      {error && (
        <div
          role="alert"
          className="bg-[#261417] border border-[#4B2329] rounded-md px-3.5 py-2.5 text-xs text-[#E06C75] flex items-center gap-2"
        >
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        {/* Configuration & Scope Panel */}
        <form
          onSubmit={handleStart}
          className="xl:col-span-5 bg-[#0F1216] border border-[#232931] rounded-md p-4 space-y-4"
        >
          <div className="flex items-center gap-2 text-xs font-medium text-[#E6EAEF]">
            <Radar className="w-4 h-4 text-[#22A86E]" />
            Authorized Assessment Scope
          </div>

          <div className="space-y-1">
            <label htmlFor="wa-target-url" className="block text-[11px] text-[#8B95A5]">
              Target URL
            </label>
            <input
              id="wa-target-url"
              type="url"
              required
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
              placeholder="https://staging.example.com/?q=test"
              className="w-full px-3 py-2 text-xs bg-[#0B0D10] border border-[#232931] rounded text-[#E6EAEF] font-mono focus:outline-none focus:border-[#22A86E]"
            />
          </div>

          <div className="space-y-1">
            <label htmlFor="wa-approved-domains" className="block text-[11px] text-[#8B95A5]">
              Approved Domains (comma-separated allowlist)
            </label>
            <input
              id="wa-approved-domains"
              type="text"
              required
              value={approvedDomainsText}
              onChange={(e) => {
                setDomainsEdited(true);
                setApprovedDomainsText(e.target.value);
              }}
              placeholder="staging.example.com"
              className="w-full px-3 py-2 text-xs bg-[#0B0D10] border border-[#232931] rounded text-[#E6EAEF] font-mono focus:outline-none focus:border-[#22A86E]"
            />
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1">
              <label htmlFor="wa-max-requests" className="block text-[11px] text-[#8B95A5]">
                Request Limit (2–40)
              </label>
              <input
                id="wa-max-requests"
                type="number"
                min={2}
                max={40}
                value={maxRequests}
                onChange={(e) => setMaxRequests(Number(e.target.value))}
                className="w-full px-3 py-1.5 text-xs bg-[#0B0D10] border border-[#232931] rounded text-[#E6EAEF] font-mono"
              />
            </div>
            <div className="space-y-1">
              <label htmlFor="wa-delay-ms" className="block text-[11px] text-[#8B95A5]">
                Delay (ms)
              </label>
              <input
                id="wa-delay-ms"
                type="number"
                min={0}
                max={2000}
                value={delayMs}
                onChange={(e) => setDelayMs(Number(e.target.value))}
                className="w-full px-3 py-1.5 text-xs bg-[#0B0D10] border border-[#232931] rounded text-[#E6EAEF] font-mono"
              />
            </div>
          </div>

          <div className="space-y-2 border-t border-[#232931] pt-3">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-medium text-[#C8D0DA]">
                Assessment Modules ({selectedModules.length}/{modules.length || 9})
              </span>
              <div className="flex gap-2 text-[11px]">
                <button
                  type="button"
                  onClick={() => setSelectedModules(modules.map((m) => m.id))}
                  className="text-[#22A86E] hover:underline"
                >
                  All
                </button>
                <button
                  type="button"
                  onClick={() => setSelectedModules([])}
                  className="text-[#8B95A5] hover:underline"
                >
                  None
                </button>
              </div>
            </div>
            <div className="space-y-1.5 max-h-56 overflow-y-auto pr-1">
              {modules.map((mod) => (
                <label
                  key={mod.id}
                  className="flex items-start gap-2 p-2 rounded bg-[#0B0D10] border border-[#1B2129] hover:border-[#2C3540] cursor-pointer"
                >
                  <input
                    type="checkbox"
                    checked={selectedModules.includes(mod.id)}
                    onChange={() => toggleModule(mod.id)}
                    className="mt-0.5 accent-[#22A86E]"
                  />
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-medium text-[#E6EAEF]">{mod.name}</span>
                      <span className="text-[10px] font-mono text-[#6B7685]">{mod.owaspRef}</span>
                    </div>
                    <p className="text-[11px] text-[#8B95A5] mt-0.5">{mod.safetyNote}</p>
                  </div>
                </label>
              ))}
            </div>
          </div>

          <div className="space-y-2 border-t border-[#232931] pt-3">
            <label htmlFor="wa-mode" className="block text-[11px] text-[#8B95A5]">
              Testing Mode
            </label>
            <select
              id="wa-mode"
              value={mode}
              onChange={(e) => {
                const next = e.target.value as 'passive' | 'active_opt_in';
                setMode(next);
                if (next === 'passive') setActiveOptIn(false);
              }}
              className="w-full px-3 py-2 text-xs bg-[#0B0D10] border border-[#232931] rounded text-[#E6EAEF]"
            >
              <option value="passive">Passive Read-Only (Default)</option>
              <option value="active_opt_in">Active Opt-In (Non-Destructive Checks)</option>
            </select>

            {mode === 'active_opt_in' && (
              <label className="flex items-start gap-2 text-[11px] text-[#D9A441] bg-[#1F1A10] border border-[#42351C] rounded p-2.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={activeOptIn}
                  onChange={(e) => setActiveOptIn(e.target.checked)}
                  className="mt-0.5 accent-[#D9A441]"
                />
                <span>
                  I explicitly opt into bounded, non-destructive checks within the approved scope. SQLi checks may append a single quote to existing query values to detect database errors; no data extraction, database writes, or destructive operations are performed.
                </span>
              </label>
            )}

            <label className="flex items-start gap-2 text-[11px] text-[#C8D0DA] cursor-pointer pt-1">
              <input
                type="checkbox"
                checked={authorizedConfirmed}
                onChange={(e) => setAuthorizedConfirmed(e.target.checked)}
                className="mt-0.5 accent-[#22A86E]"
              />
              <span>
                I confirm I own or hold explicit written permission to assess the approved domain(s).
              </span>
            </label>
          </div>

          <div className="flex items-center gap-2 pt-1">
            {!isRunning ? (
              <button
                type="submit"
                disabled={!backendConnected}
                className="flex-1 inline-flex items-center justify-center gap-2 px-3 py-2 text-xs font-semibold bg-[#22A86E] hover:bg-[#2ABD7E] disabled:opacity-50 text-[#07110C] rounded transition-colors"
              >
                <Radar className="w-3.5 h-3.5" />
                Run Assessment
              </button>
            ) : (
              <button
                type="button"
                onClick={handleStop}
                disabled={isStopping}
                className="flex-1 inline-flex items-center justify-center gap-2 px-3 py-2 text-xs font-semibold bg-[#3E1E22] hover:bg-[#4F252B] text-[#E06C75] border border-[#5E2B31] rounded transition-colors"
              >
                <Square className="w-3.5 h-3.5" />
                {isStopping ? 'Stopping...' : 'Emergency Stop'}
              </button>
            )}
          </div>

          {activeJob && activeJob.status === 'running' && (
            <div className="bg-[#0B0D10] border border-[#232931] rounded p-3 space-y-2">
              <div className="flex items-center justify-between text-[11px]">
                <span className="inline-flex items-center gap-1.5 text-[#E6EAEF]">
                  <Loader2 className="w-3 h-3 animate-spin text-[#22A86E]" />
                  {activeJob.stage}
                </span>
                <span className="font-mono text-[#8B95A5]">
                  {activeJob.progress}% · {activeJob.requestsMade} req
                </span>
              </div>
              <div className="w-full h-1.5 bg-[#1B2129] rounded overflow-hidden">
                <div
                  className="h-full bg-[#22A86E] transition-all duration-200"
                  style={{ width: `${activeJob.progress}%` }}
                />
              </div>
            </div>
          )}
        </form>

        {/* Results Panel */}
        <div className="xl:col-span-7 space-y-4">
          {!activeRecord ? (
            <div className="bg-[#0F1216] border border-[#232931] rounded-md p-8 text-center">
              <ShieldAlert className="w-7 h-7 text-[#6B7685] mx-auto mb-2" />
              <p className="text-sm font-medium text-[#E6EAEF]">No modular assessment selected</p>
              <p className="text-xs text-[#8B95A5] mt-1">
                Configure an authorized target scope on the left and run the passive assessment modules.
              </p>
            </div>
          ) : (
            <div className="bg-[#0F1216] border border-[#232931] rounded-md p-4 space-y-4">
              <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[#232931] pb-3">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-xs text-[#8B95A5]">{activeRecord.id}</span>
                    <span className="text-sm font-semibold text-[#E6EAEF]">
                      {activeRecord.hostname}
                    </span>
                    <span className="text-xs font-mono text-[#22A86E]">
                      Grade {activeRecord.grade} ({activeRecord.score}/100)
                    </span>
                  </div>
                  <p className="text-[11px] text-[#8B95A5] mt-1">{activeRecord.summary}</p>
                </div>
                <div className="flex gap-4 text-[11px] font-mono">
                  <span className="text-[#E06C75]">
                    {activeRecord.confirmedCount} confirmed
                  </span>
                  <span className="text-[#D9A441]">
                    {activeRecord.potentialCount} potential
                  </span>
                  <span className="text-[#8B95A5]">
                    {activeRecord.inconclusiveCount} inconclusive
                  </span>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                {activeRecord.moduleSummaries.map((ms) => {
                  const isSelected = moduleFilter === ms.id;
                  const statusColor =
                    ms.status === 'error'
                      ? 'text-[#E06C75]'
                      : ms.status === 'stopped'
                        ? 'text-[#D9A441]'
                        : 'text-[#22A86E]';
                  return (
                    <button
                      key={ms.id}
                      type="button"
                      onClick={() => setModuleFilter(isSelected ? 'all' : ms.id)}
                      className={`text-left px-2.5 py-2 rounded border transition-colors ${
                        isSelected
                          ? 'bg-[#151B22] border-[#22A86E]'
                          : 'bg-[#0B0D10] border-[#1B2129] hover:border-[#2C3540]'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[11px] font-medium text-[#E6EAEF] truncate">
                          {ms.name.replace(/ Assessment$/, '')}
                        </span>
                        <span className={`text-[10px] font-mono uppercase shrink-0 ${statusColor}`}>
                          {ms.status}
                        </span>
                      </div>
                      <div className="text-[10px] font-mono text-[#8B95A5] mt-1">
                        {ms.confirmedCount}C · {ms.potentialCount}P · {ms.inconclusiveCount}I
                      </div>
                      {ms.error && (
                        <div className="text-[10px] text-[#E06C75] mt-0.5 truncate" title={ms.error}>
                          {ms.error}
                        </div>
                      )}
                    </button>
                  );
                })}
              </div>

              <div className="flex flex-wrap items-center gap-3">
                <select
                  aria-label="Filter by confidence"
                  value={confidenceFilter}
                  onChange={(e) =>
                    setConfidenceFilter(e.target.value as 'all' | WebAssessmentFinding['confidence'])
                  }
                  className="px-2.5 py-1.5 text-xs bg-[#0B0D10] border border-[#232931] rounded text-[#E6EAEF]"
                >
                  <option value="all">All Confidence Levels</option>
                  <option value="confirmed">Confirmed Only</option>
                  <option value="potential">Potential Only</option>
                  <option value="inconclusive">Inconclusive Only</option>
                </select>
                <select
                  aria-label="Filter by module"
                  value={moduleFilter}
                  onChange={(e) => setModuleFilter(e.target.value)}
                  className="px-2.5 py-1.5 text-xs bg-[#0B0D10] border border-[#232931] rounded text-[#E6EAEF]"
                >
                  <option value="all">All Modules</option>
                  {activeRecord.moduleSummaries.map((ms) => (
                    <option key={ms.id} value={ms.id}>
                      {ms.name} ({ms.findingCount})
                    </option>
                  ))}
                </select>
              </div>

              <div className="space-y-2.5 max-h-[520px] overflow-y-auto pr-1">
                {filteredFindings.length === 0 ? (
                  <div className="text-xs text-[#8B95A5] py-6 text-center flex items-center justify-center gap-2">
                    <CheckCircle2 className="w-4 h-4 text-[#22A86E]" />
                    No findings match the current filter.
                  </div>
                ) : (
                  filteredFindings.map((f) => {
                    const conf = CONFIDENCE_STYLES[f.confidence];
                    return (
                      <div
                        key={f.id}
                        className="bg-[#0B0D10] border border-[#232931] rounded p-3 space-y-1.5"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2 min-w-0">
                            <SeverityText severity={f.severity} />
                            <span className={`text-[10px] font-mono font-semibold ${conf.cls}`}>
                              {conf.label}
                            </span>
                            <span className="text-xs font-medium text-[#E6EAEF]">{f.title}</span>
                          </div>
                          <span className="text-[10px] font-mono text-[#6B7685]">
                            {f.module} · {f.owaspRef}
                          </span>
                        </div>
                        <p className="text-[11px] font-mono text-[#C8D0DA] break-words">
                          Evidence: {f.evidence}
                        </p>
                        <p className="text-[11px] text-[#8B95A5]">{f.explanation}</p>
                        <p className="text-[11px] text-[#3CC28A]">
                          Remediation: {f.recommendation}
                        </p>
                      </div>
                    );
                  })
                )}
              </div>
            </div>
          )}

          {/* SQLite Assessment History */}
          <div className="bg-[#0F1216] border border-[#232931] rounded-md p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="text-xs font-medium text-[#E6EAEF] flex items-center gap-1.5">
                <HelpCircle className="w-3.5 h-3.5 text-[#8B95A5]" />
                Saved Modular Assessments (SQLite: {history.length})
              </h2>
            </div>
            {history.length === 0 ? (
              <p className="text-xs text-[#6B7685]">No modular web assessments saved yet.</p>
            ) : (
              <div className="space-y-1.5 max-h-56 overflow-y-auto">
                {history.map((item) => (
                  <div
                    key={item.id}
                    className={`flex items-center justify-between gap-3 px-3 py-2 rounded border text-xs cursor-pointer transition-colors ${
                      activeRecord?.id === item.id
                        ? 'bg-[#151B22] border-[#22A86E]'
                        : 'bg-[#0B0D10] border-[#1B2129] hover:border-[#2C3540]'
                    }`}
                    onClick={() => setActiveRecord(item)}
                  >
                    <div className="min-w-0">
                      <span className="font-mono text-[#8B95A5] mr-2">{item.id}</span>
                      <span className="text-[#E6EAEF] font-medium">{item.hostname}</span>
                      <span className="text-[#6B7685] ml-2 font-mono text-[10px]">
                        {item.mode} · Grade {item.grade} · {formatShortTimestamp(item.timestamp)}
                      </span>
                    </div>
                    <button
                      type="button"
                      aria-label={`Delete assessment ${item.id}`}
                      onClick={(ev) => {
                        ev.stopPropagation();
                        setPendingDeleteId(item.id);
                      }}
                      className="text-[#6B7685] hover:text-[#E06C75] p-1"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>

      <ConfirmDialog
        open={pendingDeleteId !== null}
        title="Delete Web Assessment"
        description={`Remove assessment "${pendingDeleteId ?? ''}" from local SQLite history?`}
        confirmLabel="Delete"
        variant="danger"
        onCancel={() => setPendingDeleteId(null)}
        onConfirm={() => void handleConfirmDelete()}
      />
    </div>
  );
}

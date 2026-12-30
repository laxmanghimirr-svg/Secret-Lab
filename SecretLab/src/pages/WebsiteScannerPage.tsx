import React, { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  BookmarkPlus,
  Cpu,
  Download,
  GitCompare,
  Globe,
  Loader2,
  Lock,
  ShieldCheck,
  Square,
  Trash2,
} from 'lucide-react';
import {
  ApiClientError,
  analyzeFindingsWithOllama,
  deleteScanTarget,
  diffWebsiteScans,
  fetchRemediationStatuses,
  fetchScanTargets,
  getWebsiteScanJob,
  saveScanTarget,
  startWebsiteScanJob,
  stopWebsiteScanJob,
  updateRemediationStatus,
} from '../services/apiClient';
import { buildFindingKey } from '../types/promptlab';
import type {
  AppSettings,
  BackendHealthResponse,
  LocalConfig,
  OllamaStatusResponse,
  RemediationEntry,
  RemediationStatusValue,
  ScanDiffResult,
  ScanTargetProfile,
  WebsiteScanJob,
  WebsiteScanRecord,
} from '../types/promptlab';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { downloadTextFile, formatShortTimestamp, SeverityText } from '../components/StatusText';

interface WebsiteScannerPageProps {
  settings: AppSettings;
  health: BackendHealthResponse | null;
  ollamaStatus: OllamaStatusResponse | null;
  localConfig: LocalConfig | null;
  scans: WebsiteScanRecord[];
  onSaveScan: (scan: WebsiteScanRecord) => void;
  onDeleteScan: (scanId: string) => void;
}

type ResultTab = 'findings' | 'headers' | 'tls' | 'redirects' | 'cookies' | 'robots' | 'crawl';

export function WebsiteScannerPage({
  settings,
  health,
  ollamaStatus,
  localConfig,
  scans,
  onSaveScan,
  onDeleteScan,
}: WebsiteScannerPageProps) {
  const backendConnected = Boolean(health?.connected);
  const installedModels = ollamaStatus?.models ?? [];
  const ollamaConnected = Boolean(ollamaStatus?.connected) && installedModels.length > 0;

  const [targetUrl, setTargetUrl] = useState('');
  const [approvedDomainsText, setApprovedDomainsText] = useState(
    (localConfig?.approved_domains ?? []).join(', ')
  );
  const [domainsEdited, setDomainsEdited] = useState(false);
  const [authorizedConfirmed, setAuthorizedConfirmed] = useState(false);
  const [maxPages, setMaxPages] = useState(3);
  const [maxDepth, setMaxDepth] = useState(1);
  const [maxRequests, setMaxRequests] = useState(15);
  const [activeJob, setActiveJob] = useState<WebsiteScanJob | null>(null);
  const [isStopping, setIsStopping] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [activeScan, setActiveScan] = useState<WebsiteScanRecord | null>(scans[0] ?? null);
  const [activeTab, setActiveTab] = useState<ResultTab>('findings');
  const [aiAnalyzing, setAiAnalyzing] = useState(false);
  const [aiAnalysis, setAiAnalysis] = useState<{
    text: string;
    model: string;
    disclaimer: string;
  } | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);
  const [selectedModel, setSelectedModel] = useState('');
  const [pendingDeleteId, setPendingDeleteId] = useState<string | null>(null);
  const [targetProfiles, setTargetProfiles] = useState<ScanTargetProfile[]>([]);
  const [profileName, setProfileName] = useState('');
  const [profileMessage, setProfileMessage] = useState<string | null>(null);
  const [remediationMap, setRemediationMap] = useState<Record<string, RemediationEntry>>({});
  const [baselineScanId, setBaselineScanId] = useState<string>('');
  const [currentScanId, setCurrentScanId] = useState<string>('');
  const [diffResult, setDiffResult] = useState<ScanDiffResult | null>(null);
  const [diffLoading, setDiffLoading] = useState(false);

  const pollTimerRef = useRef<number | null>(null);
  const isMountedRef = useRef(true);
  const isScanning = activeJob?.status === 'running';

  const clearPollTimer = () => {
    if (pollTimerRef.current !== null) {
      window.clearTimeout(pollTimerRef.current);
      pollTimerRef.current = null;
    }
  };

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
      clearPollTimer();
    };
  }, []);

  useEffect(() => {
    if (!domainsEdited && localConfig?.approved_domains) {
      setApprovedDomainsText(localConfig.approved_domains.join(', '));
    }
  }, [localConfig?.approved_domains, domainsEdited]);

  useEffect(() => {
    if (!activeScan && scans.length > 0) {
      setActiveScan(scans[0]);
    }
    if (scans.length >= 2) {
      if (!currentScanId || !scans.some((s) => s.id === currentScanId)) {
        setCurrentScanId(scans[0].id);
      }
      if (!baselineScanId || !scans.some((s) => s.id === baselineScanId)) {
        setBaselineScanId(scans[1].id);
      }
    }
  }, [scans, activeScan, baselineScanId, currentScanId]);

  useEffect(() => {
    if (!backendConnected) return;
    let cancelled = false;
    void fetchScanTargets(settings.apiBaseUrl)
      .then((res) => {
        if (!cancelled) setTargetProfiles(res.items);
      })
      .catch((err) => {
        if (cancelled) return;
        if (err instanceof ApiClientError && err.statusCode === 404) return;
        setError(err instanceof Error ? err.message : 'Could not load saved target profiles.');
      });
    void fetchRemediationStatuses(settings.apiBaseUrl)
      .then((res) => {
        if (cancelled) return;
        const next: Record<string, RemediationEntry> = {};
        for (const item of res.items) next[item.findingKey] = item;
        setRemediationMap(next);
      })
      .catch((err) => {
        if (cancelled) return;
        if (err instanceof ApiClientError && err.statusCode === 404) return;
        setError(err instanceof Error ? err.message : 'Could not load remediation statuses.');
      });
    return () => {
      cancelled = true;
    };
  }, [backendConnected, settings.apiBaseUrl]);

  useEffect(() => {
    if (installedModels.length === 0) {
      setSelectedModel('');
      return;
    }
    if (!installedModels.some((m) => m.name === selectedModel)) {
      const preferred =
        installedModels.find((m) => m.name === localConfig?.default_model)?.name ??
        installedModels[0].name;
      setSelectedModel(preferred);
    }
  }, [installedModels, localConfig?.default_model, selectedModel]);

  const pollJob = async (jobId: string) => {
    try {
      const latest = await getWebsiteScanJob(settings.apiBaseUrl, jobId);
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
        setActiveScan(latest.result);
        setActiveTab('findings');
        onSaveScan(latest.result);
      }
      if (latest.status === 'failed') {
        setError(latest.error || 'Website assessment failed.');
      } else if (latest.status === 'stopped' && !latest.result) {
        setError('Assessment was stopped before completing.');
      }
    } catch (err) {
      if (!isMountedRef.current) return;
      setIsStopping(false);
      setActiveJob(null);
      setError(err instanceof Error ? err.message : 'Lost connection while polling scan progress.');
    }
  };

  const handleRunScan = async (e: React.FormEvent) => {
    e.preventDefault();
    clearPollTimer();
    setError(null);
    setAiAnalysis(null);
    setAiError(null);
    setIsStopping(false);

    if (!backendConnected) {
      setError('DISCONNECTED: Secret Lab backend server is unreachable.');
      return;
    }

    const approvedDomains = approvedDomainsText
      .split(/[\s,]+/)
      .map((d) => d.trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0] ?? '')
      .filter(Boolean);

    if (!targetUrl.trim()) {
      setError('Enter a target website URL before starting an assessment.');
      return;
    }

    if (approvedDomains.length === 0) {
      setError('Specify at least one approved domain in your authorized scope.');
      return;
    }

    try {
      const job = await startWebsiteScanJob(settings.apiBaseUrl, {
        target_url: targetUrl.trim(),
        approved_domains: approvedDomains,
        authorized_confirmed: authorizedConfirmed,
        max_pages: maxPages,
        max_depth: maxDepth,
        max_requests: maxRequests,
        timeout_ms: 8000,
        delay_ms: 250,
      });
      if (!isMountedRef.current) return;
      setActiveJob(job);
      pollTimerRef.current = window.setTimeout(() => {
        void pollJob(job.jobId);
      }, 350);
    } catch (err) {
      setActiveJob(null);
      setError(err instanceof Error ? err.message : 'Website assessment failed to start.');
    }
  };

  const handleStopScan = async () => {
    if (!activeJob || activeJob.status !== 'running' || isStopping) return;
    setIsStopping(true);
    try {
      const updated = await stopWebsiteScanJob(settings.apiBaseUrl, activeJob.jobId);
      if (isMountedRef.current) {
        setActiveJob(updated);
      }
    } catch (err) {
      if (isMountedRef.current) {
        setIsStopping(false);
        setError(err instanceof Error ? err.message : 'Unable to stop the active scan.');
      }
    }
  };

  const handleAnalyzeWithOllama = async () => {
    if (!activeScan) return;
    if (!backendConnected) {
      setAiError('DISCONNECTED: Secret Lab backend server is unreachable.');
      return;
    }
    if (!ollamaConnected || !selectedModel) {
      setAiError('OLLAMA NOT RUNNING: Start Ollama locally and pull a model first.');
      return;
    }
    setAiError(null);
    setAiAnalyzing(true);
    try {
      const result = await analyzeFindingsWithOllama(settings.apiBaseUrl, {
        endpoint: localConfig?.ollama_endpoint,
        model_id: selectedModel,
        context_title: `Authorized Website Assessment: ${activeScan.hostname} (Grade ${activeScan.grade})`,
        findings: activeScan.findings.map((f) => ({
          title: f.title,
          severity: f.severity,
          evidence: f.evidence,
          recommendation: f.recommendation,
        })),
      });
      setAiAnalysis({
        text: result.analysis,
        model: result.model,
        disclaimer: result.disclaimer,
      });
    } catch (err) {
      setAiError(
        err instanceof Error
          ? err.message
          : 'OLLAMA NOT RUNNING: Could not reach local Ollama to analyze scan findings.'
      );
    } finally {
      setAiAnalyzing(false);
    }
  };

  const handleExportMarkdown = () => {
    if (!activeScan) return;
    const lines = [
      `# Secret Lab Website Assessment — ${activeScan.hostname}`,
      '',
      `- **Scan ID**: ${activeScan.id}`,
      `- **Target URL**: ${activeScan.targetUrl}`,
      `- **Final URL**: ${activeScan.finalUrl}`,
      `- **Completed**: ${activeScan.completedAt || activeScan.timestamp}`,
      `- **Duration**: ${typeof activeScan.durationMs === 'number' ? `${activeScan.durationMs} ms` : `${activeScan.responseTimeMs} ms`}`,
      `- **Requests Made**: ${activeScan.requestsMade ?? activeScan.crawledPages.length}`,
      `- **Score / Grade**: ${activeScan.score}/100 (Grade ${activeScan.grade})`,
      `- **HTTP Status**: ${activeScan.statusCode} (${activeScan.responseTimeMs} ms)`,
      '',
      '## Findings & Recommendations',
      '',
      ...activeScan.findings.flatMap((f) => [
        `### [${f.severity.toUpperCase()}] ${f.title} (${f.owaspRef})`,
        `- **Finding ID**: ${f.id}`,
        `- **Affected URL**: ${f.affectedUrl || activeScan.finalUrl}`,
        `- **Detection Method**: ${f.detectionMethod || 'Non-destructive HTTP/TLS inspection'}`,
        `- **Timestamp**: ${f.timestamp || activeScan.timestamp}`,
        `- **Evidence**: ${f.evidence}`,
        ...(f.explanation ? [`- **Explanation**: ${f.explanation}`] : []),
        `- **Recommended Remediation**: ${f.recommendation}`,
        '',
      ]),
    ];
    if (aiAnalysis) {
      lines.push(
        `## Local Ollama Analysis (${aiAnalysis.model} — Verify Manually)`,
        '',
        aiAnalysis.text,
        ''
      );
    }
    downloadTextFile(
      `promptlab-webscan-${activeScan.hostname}.md`,
      lines.join('\n'),
      'text/markdown;charset=utf-8;'
    );
  };

  const handleExportJson = () => {
    if (!activeScan) return;
    downloadTextFile(
      `promptlab-webscan-${activeScan.hostname}.json`,
      JSON.stringify({ ...activeScan, aiAnalysis }, null, 2),
      'application/json;charset=utf-8;'
    );
  };

  const handleSaveProfile = async () => {
    setProfileMessage(null);
    const trimmedUrl = targetUrl.trim();
    const label = profileName.trim() || trimmedUrl;
    if (!trimmedUrl.startsWith('http://') && !trimmedUrl.startsWith('https://')) {
      setError('Enter a valid http:// or https:// Target URL before saving a profile.');
      return;
    }
    try {
      const domains = approvedDomainsText
        .split(/[,\s]+/)
        .map((d) => d.trim())
        .filter(Boolean);
      const saved = await saveScanTarget(settings.apiBaseUrl, {
        name: label,
        target_url: trimmedUrl,
        approved_domains: domains,
        max_pages: maxPages,
        max_depth: maxDepth,
        max_requests: maxRequests,
      });
      setTargetProfiles((prev) => [saved, ...prev.filter((p) => p.id !== saved.id)]);
      setProfileName('');
      setProfileMessage(`Saved target profile "${saved.name}".`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not save target profile.');
    }
  };

  const handleLoadProfile = (profile: ScanTargetProfile) => {
    setTargetUrl(profile.targetUrl);
    setApprovedDomainsText(profile.approvedDomains.join(', '));
    setDomainsEdited(true);
    setMaxPages(profile.maxPages);
    setMaxDepth(profile.maxDepth);
    setMaxRequests(profile.maxRequests);
    setProfileMessage(`Loaded "${profile.name}". Confirm authorization before scanning.`);
  };

  const handleDeleteProfile = async (targetId: string) => {
    try {
      await deleteScanTarget(settings.apiBaseUrl, targetId);
      setTargetProfiles((prev) => prev.filter((p) => p.id !== targetId));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not delete target profile.');
    }
  };

  const handleCompareScans = async () => {
    if (!baselineScanId || !currentScanId || baselineScanId === currentScanId) {
      setError('Select two different scans to compare.');
      return;
    }
    setError(null);
    setDiffLoading(true);
    try {
      const res = await diffWebsiteScans(settings.apiBaseUrl, baselineScanId, currentScanId);
      setDiffResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not compare selected scans.');
    } finally {
      setDiffLoading(false);
    }
  };

  const handleRemediationChange = async (
    findingKey: string,
    status: RemediationStatusValue,
    title: string,
    severity: string,
    targetHost: string
  ) => {
    try {
      const updated = await updateRemediationStatus(settings.apiBaseUrl, findingKey, {
        status,
        title,
        severity,
        target_host: targetHost,
      });
      setRemediationMap((prev) => ({ ...prev, [findingKey]: updated }));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not update remediation status.');
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-3">
        <div className="space-y-1">
          <h1 className="text-xl font-semibold text-[#E6EAEF]">Website Assessment</h1>
          <p className="text-xs text-[#8B95A5] max-w-2xl">
            Scope: <span className="text-[#D9A441] font-medium">External website target</span> (read-only
            HTTP/TLS inspection, works without Ollama). Optional findings explanation runs via{' '}
            <span className="text-[#3CC28A] font-medium">local Ollama only</span>.
          </p>
        </div>

        <span className="text-[11px] font-mono">
          {!backendConnected ? (
            <span className="text-[#E06C75]">DISCONNECTED</span>
          ) : health?.allowLocalLabScans ? (
            <span className="text-[#D9A441]">Local lab scanning enabled</span>
          ) : (
            <span className="text-[#8B95A5]">Private IPs &amp; metadata blocked</span>
          )}
        </span>
      </div>

      {/* Saved Target Profiles */}
      <div className="bg-[#13171C] border border-[#232931] rounded-md p-3.5 space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-[11px] font-semibold uppercase tracking-wider text-[#9AA4B2]">
            Saved Target Profiles (SQLite)
          </span>
          <div className="flex items-center gap-2">
            <input
              type="text"
              value={profileName}
              onChange={(e) => setProfileName(e.target.value)}
              placeholder="Profile label (optional)"
              className="bg-[#0B0D10] border border-[#232931] rounded px-2.5 py-1 text-xs text-[#E6EAEF] placeholder:text-[#5B6573] w-44"
            />
            <button
              type="button"
              onClick={() => void handleSaveProfile()}
              disabled={!backendConnected || !targetUrl.trim()}
              className="px-2.5 py-1 text-xs font-medium bg-[#0B0D10] hover:bg-[#191F26] disabled:opacity-45 text-[#E6EAEF] border border-[#232931] rounded flex items-center gap-1.5"
            >
              <BookmarkPlus className="w-3.5 h-3.5 text-[#3CC28A]" />
              <span>Save Target</span>
            </button>
          </div>
        </div>
        {profileMessage && (
          <p className="text-[11px] text-[#3CC28A]">{profileMessage}</p>
        )}
        {targetProfiles.length === 0 ? (
          <p className="text-[11px] text-[#6B7685]">
            No saved target profiles yet. Enter a URL below and click &ldquo;Save Target&rdquo; for one-click repeat scans.
          </p>
        ) : (
          <div className="flex flex-wrap gap-2">
            {targetProfiles.map((p) => (
              <div
                key={p.id}
                className="flex items-center gap-1 bg-[#0B0D10] border border-[#232931] rounded px-2.5 py-1 text-xs"
              >
                <button
                  type="button"
                  onClick={() => handleLoadProfile(p)}
                  className="text-[#E6EAEF] hover:text-[#3CC28A] transition-colors font-medium"
                  title={p.targetUrl}
                >
                  {p.name}
                </button>
                <button
                  type="button"
                  onClick={() => void handleDeleteProfile(p.id)}
                  aria-label={`Delete target profile ${p.name}`}
                  className="text-[#6B7685] hover:text-[#E06C75] ml-1"
                >
                  <Trash2 className="w-3 h-3" />
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Scan Diffing & Regression Tracker */}
      {scans.length >= 2 && (
        <div className="bg-[#13171C] border border-[#232931] rounded-md p-3.5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <GitCompare className="w-4 h-4 text-[#3CC28A]" />
              <span className="text-[11px] font-semibold uppercase tracking-wider text-[#9AA4B2]">
                Scan Comparison &amp; Regression Tracker
              </span>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <select
                value={baselineScanId}
                onChange={(e) => setBaselineScanId(e.target.value)}
                aria-label="Baseline scan"
                className="bg-[#0B0D10] border border-[#232931] rounded px-2 py-1 text-xs text-[#E6EAEF]"
              >
                {scans.map((s) => (
                  <option key={s.id} value={s.id}>
                    Base: {s.hostname} ({s.score}/100 · {formatShortTimestamp(s.timestamp)})
                  </option>
                ))}
              </select>
              <select
                value={currentScanId}
                onChange={(e) => setCurrentScanId(e.target.value)}
                aria-label="Current scan"
                className="bg-[#0B0D10] border border-[#232931] rounded px-2 py-1 text-xs text-[#E6EAEF]"
              >
                {scans.map((s) => (
                  <option key={s.id} value={s.id}>
                    Current: {s.hostname} ({s.score}/100 · {formatShortTimestamp(s.timestamp)})
                  </option>
                ))}
              </select>
              <button
                type="button"
                onClick={() => void handleCompareScans()}
                disabled={diffLoading || !backendConnected}
                className="px-2.5 py-1 text-xs font-semibold bg-[#22A86E] hover:bg-[#2ABD7E] disabled:opacity-45 text-[#07110C] rounded"
              >
                {diffLoading ? 'Comparing...' : 'Compare'}
              </button>
            </div>
          </div>
          {diffResult && (
            <div className="bg-[#0B0D10] border border-[#232931] rounded p-3 space-y-2 text-xs">
              <div className="flex flex-wrap items-center gap-4 font-mono">
                <span className="text-[#E6EAEF]">
                  Score: {diffResult.baselineScore} ({diffResult.baselineGrade}) &rarr;{' '}
                  {diffResult.currentScore} ({diffResult.currentGrade})
                </span>
                <span
                  className={
                    diffResult.scoreDelta > 0
                      ? 'text-[#3CC28A]'
                      : diffResult.scoreDelta < 0
                        ? 'text-[#E06C75]'
                        : 'text-[#8B95A5]'
                  }
                >
                  Delta: {diffResult.scoreDelta >= 0 ? `+${diffResult.scoreDelta}` : diffResult.scoreDelta}
                </span>
                <span className="text-[#E06C75]">New: {diffResult.newFindings.length}</span>
                <span className="text-[#3CC28A]">Resolved: {diffResult.resolvedFindings.length}</span>
                <span className="text-[#D9A441]">Persisting: {diffResult.persistingFindings.length}</span>
              </div>
              {diffResult.newFindings.length > 0 && (
                <p className="text-[#E06C75]">
                  New: {diffResult.newFindings.map((f) => f.title).join(' · ')}
                </p>
              )}
              {diffResult.resolvedFindings.length > 0 && (
                <p className="text-[#3CC28A]">
                  Resolved: {diffResult.resolvedFindings.map((f) => f.title).join(' · ')}
                </p>
              )}
            </div>
          )}
        </div>
      )}

      {/* Assessment Scope Form */}
      <form
        onSubmit={handleRunScan}
        className="bg-[#13171C] border border-[#232931] rounded-md p-4 space-y-4"
      >
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
          <div className="lg:col-span-6 space-y-1">
            <label htmlFor="scan-url" className="text-xs font-medium text-[#C8D0DA]">
              Target URL
            </label>
            <div className="relative">
              <Globe className="w-3.5 h-3.5 text-[#6B7685] absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                id="scan-url"
                type="url"
                required
                value={targetUrl}
                onChange={(e) => setTargetUrl(e.target.value)}
                placeholder="https://your-owned-domain.com"
                className="w-full h-9 pl-9 pr-3 text-xs font-mono bg-[#0B0D10] border border-[#232931] rounded text-[#E6EAEF] placeholder-[#5B6472] focus:outline-none focus:border-[#22A86E]"
              />
            </div>
          </div>

          <div className="lg:col-span-2 space-y-1">
            <label htmlFor="max-pages" className="text-xs font-medium text-[#C8D0DA]">
              Page Limit
            </label>
            <select
              id="max-pages"
              value={maxPages}
              onChange={(e) => setMaxPages(Number(e.target.value))}
              className="w-full h-9 px-2.5 text-xs bg-[#0B0D10] border border-[#232931] rounded text-[#E6EAEF] focus:outline-none focus:border-[#22A86E]"
            >
              <option value={1}>1 page</option>
              <option value={3}>3 pages</option>
              <option value={5}>5 pages</option>
              <option value={8}>8 pages</option>
            </select>
          </div>

          <div className="lg:col-span-2 space-y-1">
            <label htmlFor="max-depth" className="text-xs font-medium text-[#C8D0DA]">
              Crawl Depth
            </label>
            <select
              id="max-depth"
              value={maxDepth}
              onChange={(e) => setMaxDepth(Number(e.target.value))}
              className="w-full h-9 px-2.5 text-xs bg-[#0B0D10] border border-[#232931] rounded text-[#E6EAEF] focus:outline-none focus:border-[#22A86E]"
            >
              <option value={0}>Depth 0</option>
              <option value={1}>Depth 1</option>
              <option value={2}>Depth 2</option>
            </select>
          </div>

          <div className="lg:col-span-2 space-y-1">
            <label htmlFor="max-requests" className="text-xs font-medium text-[#C8D0DA]">
              Max Requests
            </label>
            <select
              id="max-requests"
              value={maxRequests}
              onChange={(e) => setMaxRequests(Number(e.target.value))}
              className="w-full h-9 px-2.5 text-xs bg-[#0B0D10] border border-[#232931] rounded text-[#E6EAEF] focus:outline-none focus:border-[#22A86E]"
            >
              <option value={6}>6 requests</option>
              <option value={10}>10 requests</option>
              <option value={15}>15 requests</option>
              <option value={25}>25 requests</option>
            </select>
          </div>
        </div>

        <div className="space-y-1">
          <label htmlFor="approved-domains" className="text-xs font-medium text-[#C8D0DA]">
            Approved Domains Allowlist (comma-separated, supports *.domain.com)
          </label>
          <input
            id="approved-domains"
            type="text"
            required
            value={approvedDomainsText}
            onChange={(e) => {
              setDomainsEdited(true);
              setApprovedDomainsText(e.target.value);
            }}
            placeholder="your-owned-domain.com, *.staging.your-owned-domain.com"
            className="w-full h-9 px-3 text-xs font-mono bg-[#0B0D10] border border-[#232931] rounded text-[#E6EAEF] placeholder-[#5B6472] focus:outline-none focus:border-[#22A86E]"
          />
        </div>

        <label className="flex items-start gap-2.5 px-3 py-2.5 rounded bg-[#0F1216] border border-[#232931] cursor-pointer">
          <input
            type="checkbox"
            checked={authorizedConfirmed}
            onChange={(e) => setAuthorizedConfirmed(e.target.checked)}
            className="mt-0.5 accent-[#22A86E]"
          />
          <span className="text-xs text-[#9AA4B2] leading-relaxed">
            I confirm that I own this target or hold explicit written permission to run
            non-destructive configuration checks against the approved domain(s) above.
          </span>
        </label>

        {/* Live Scan Job Progress */}
        {activeJob && activeJob.status === 'running' && (
          <div className="px-3.5 py-3 rounded bg-[#0F1216] border border-[#232931] space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <div className="flex items-center gap-2 text-[#E6EAEF]">
                <Loader2 className="w-3.5 h-3.5 animate-spin text-[#22A86E]" />
                <span className="font-medium">{activeJob.stage}</span>
              </div>
              <span className="font-mono text-[#8B95A5]">
                {activeJob.progress}% · {activeJob.requestsMade} req(s) · {activeJob.jobId}
              </span>
            </div>
            <div className="w-full h-1.5 bg-[#0B0D10] rounded overflow-hidden">
              <div
                className="h-full bg-[#22A86E] transition-all duration-200"
                style={{ width: `${Math.max(4, activeJob.progress)}%` }}
              />
            </div>
          </div>
        )}

        {error && (
          <div
            role="alert"
            className="px-3 py-2.5 rounded bg-[#261417] border border-[#4B2329] text-xs text-[#E06C75] flex items-center gap-2"
          >
            <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-3">
          <p className="text-[11px] text-[#6B7685]">
            {backendConnected
              ? 'Read-only HTTP GET checks with IP pinning, hop-by-hop redirect checks, timeouts, and rate limits.'
              : 'DISCONNECTED: Start the Secret Lab backend server to run assessments.'}
          </p>
          <div className="flex items-center gap-2">
            {isScanning && (
              <button
                type="button"
                onClick={handleStopScan}
                disabled={isStopping}
                className="px-3.5 py-2 text-xs font-medium bg-[#261417] hover:bg-[#341A1E] disabled:opacity-60 border border-[#4B2329] text-[#E06C75] rounded transition-colors flex items-center gap-1.5 whitespace-nowrap"
              >
                <Square className="w-3 h-3 fill-current" />
                <span>{isStopping ? 'Stopping...' : 'Stop Scan'}</span>
              </button>
            )}
            <button
              type="submit"
              disabled={isScanning || !authorizedConfirmed || !backendConnected}
              className="px-4 py-2 text-xs font-semibold bg-[#22A86E] hover:bg-[#2ABD7E] disabled:opacity-50 text-[#07110C] rounded transition-colors flex items-center gap-2 whitespace-nowrap"
            >
              {isScanning ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <ShieldCheck className="w-3.5 h-3.5" />
              )}
              <span>{isScanning ? 'Running Assessment...' : 'Start Assessment'}</span>
            </button>
          </div>
        </div>
      </form>

      {/* Results Area */}
      {!activeScan ? (
        <section className="bg-[#13171C] border border-[#232931] rounded-md px-6 py-10 text-center space-y-1.5">
          <p className="text-sm font-medium text-[#E6EAEF]">No assessment results yet</p>
          <p className="text-xs text-[#8B95A5] max-w-md mx-auto">
            Submit an authorized target above to inspect headers, TLS certificate health, redirects,
            cookies, robots.txt, and recorded findings.
          </p>
        </section>
      ) : (
        <section className="bg-[#13171C] border border-[#232931] rounded-md overflow-hidden">
          <div className="px-4 py-3.5 border-b border-[#232931] flex flex-col lg:flex-row lg:items-center justify-between gap-3">
            <div className="space-y-0.5">
              <div className="flex flex-wrap items-center gap-2.5 text-xs">
                <h2 className="text-base font-semibold text-[#E6EAEF] font-mono">
                  {activeScan.hostname}
                </h2>
                <span className="font-mono text-[#3CC28A]">
                  Grade {activeScan.grade} ({activeScan.score}/100)
                </span>
                <span className="text-[#6B7685]">·</span>
                <span className="font-mono text-[#8B95A5]">
                  HTTP {activeScan.statusCode} · {activeScan.requestsMade ?? activeScan.crawledPages.length} req(s) ·{' '}
                  {typeof activeScan.durationMs === 'number'
                    ? `${activeScan.durationMs} ms`
                    : `${activeScan.responseTimeMs} ms`}
                </span>
                {activeScan.stoppedEarly && (
                  <span className="font-mono text-[#D9A441]">· Stopped early</span>
                )}
              </div>
              <p className="text-xs text-[#8B95A5]">
                {activeScan.summary}{' '}
                <span className="font-mono text-[#6B7685]">
                  ({formatShortTimestamp(activeScan.completedAt || activeScan.timestamp)})
                </span>
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={handleExportMarkdown}
                className="px-3 py-1.5 text-xs font-medium bg-[#0F1216] hover:bg-[#191F26] border border-[#232931] rounded text-[#C8D0DA] flex items-center gap-1.5"
              >
                <Download className="w-3.5 h-3.5 text-[#8B95A5]" />
                <span>Markdown</span>
              </button>
              <button
                type="button"
                onClick={handleExportJson}
                className="px-3 py-1.5 text-xs font-medium bg-[#0F1216] hover:bg-[#191F26] border border-[#232931] rounded text-[#C8D0DA] flex items-center gap-1.5"
              >
                <Download className="w-3.5 h-3.5 text-[#8B95A5]" />
                <span>JSON</span>
              </button>
            </div>
          </div>

          {/* Local Ollama Explain Bar */}
          <div className="px-4 py-2.5 bg-[#0F1216] border-b border-[#232931] flex flex-col md:flex-row md:items-center justify-between gap-2.5">
            <div className="flex items-center gap-2 text-xs text-[#8B95A5]">
              <Cpu className="w-3.5 h-3.5 text-[#22A86E] shrink-0" />
              <span>Optional local Ollama explanation (stays on your machine):</span>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <select
                aria-label="Select local Ollama model for analysis"
                value={selectedModel}
                onChange={(e) => setSelectedModel(e.target.value)}
                disabled={!ollamaConnected}
                className="h-8 px-2.5 text-xs font-mono bg-[#0B0D10] border border-[#232931] rounded text-[#E6EAEF] disabled:opacity-60"
              >
                {ollamaConnected ? (
                  installedModels.map((m) => (
                    <option key={m.name} value={m.name}>
                      {m.name}
                    </option>
                  ))
                ) : (
                  <option value="">
                    {backendConnected ? 'OLLAMA NOT RUNNING' : 'DISCONNECTED'}
                  </option>
                )}
              </select>
              <button
                type="button"
                onClick={handleAnalyzeWithOllama}
                disabled={aiAnalyzing || !backendConnected || !ollamaConnected || !selectedModel}
                className="h-8 px-3 text-xs font-medium bg-[#13171C] hover:bg-[#191F26] disabled:opacity-50 border border-[#2E3640] rounded text-[#C8D0DA] flex items-center gap-1.5 transition-colors"
              >
                {aiAnalyzing && <Loader2 className="w-3 h-3 animate-spin" />}
                <span>
                  {aiAnalyzing
                    ? 'Analyzing...'
                    : !backendConnected
                      ? 'DISCONNECTED'
                      : !ollamaConnected
                        ? 'OLLAMA NOT RUNNING'
                        : 'Analyze Findings'}
                </span>
              </button>
            </div>
          </div>

          {aiError && (
            <div
              role="alert"
              className="mx-4 mt-3 px-3 py-2 rounded bg-[#261417] border border-[#4B2329] text-xs text-[#E06C75]"
            >
              {aiError}
            </div>
          )}

          {aiAnalysis && (
            <div className="mx-4 mt-3 p-3.5 rounded bg-[#0B0D10] border border-[#232931] space-y-2">
              <p className="text-xs font-medium font-mono text-[#3CC28A]">
                Local Ollama Output ({aiAnalysis.model})
              </p>
              <pre className="text-xs text-[#C8D0DA] whitespace-pre-wrap leading-relaxed font-sans">
                {aiAnalysis.text}
              </pre>
              <p className="text-[11px] text-[#D9A441] pt-1.5 border-t border-[#1E242B]">
                {aiAnalysis.disclaimer}
              </p>
            </div>
          )}

          {/* Sub-tabs */}
          <div className="px-4 pt-2 border-b border-[#232931] flex flex-wrap gap-1">
            {(
              [
                ['findings', `Findings (${activeScan.findings.length})`],
                ['headers', `Headers (${activeScan.headers.length})`],
                ['tls', 'TLS Certificate'],
                ['redirects', `Redirects (${activeScan.redirects?.length ?? 0})`],
                ['cookies', `Cookies (${activeScan.cookies.length})`],
                ['robots', 'robots.txt'],
                ['crawl', `Pages (${activeScan.crawledPages.length})`],
              ] as const
            ).map(([tabId, label]) => (
              <button
                key={tabId}
                type="button"
                onClick={() => setActiveTab(tabId)}
                className={`px-3 py-2 text-xs font-medium border-b-2 transition-colors whitespace-nowrap ${
                  activeTab === tabId
                    ? 'border-[#22A86E] text-[#E6EAEF]'
                    : 'border-transparent text-[#8B95A5] hover:text-[#E6EAEF]'
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          <div className="p-4">
            {activeTab === 'findings' && (
              <div className="divide-y divide-[#1E242B]">
                {activeScan.findings.length === 0 ? (
                  <p className="text-xs text-[#3CC28A] py-3">
                    No configuration issues detected in this read-only assessment.
                  </p>
                ) : (
                  activeScan.findings.map((f) => {
                    const findingKey = buildFindingKey(
                      activeScan.hostname,
                      f.category || '',
                      f.title
                    );
                    const remStatus: RemediationStatusValue =
                      remediationMap[findingKey]?.status ?? 'open';
                    return (
                    <div key={f.id} className="py-3.5 first:pt-0 last:pb-0 space-y-1.5 text-xs">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-[#6B7685]">{f.id}</span>
                          <span className="font-medium text-[#E6EAEF]">{f.title}</span>
                        </div>
                        <div className="flex items-center gap-3 font-mono">
                          <select
                            aria-label={`Remediation status for ${f.title}`}
                            value={remStatus}
                            onChange={(e) =>
                              void handleRemediationChange(
                                findingKey,
                                e.target.value as RemediationStatusValue,
                                f.title,
                                f.severity,
                                activeScan.hostname
                              )
                            }
                            className="bg-[#0B0D10] border border-[#232931] rounded px-2 py-0.5 text-[11px] font-sans text-[#C8D0DA]"
                          >
                            <option value="open">Open</option>
                            <option value="in_progress">In Progress</option>
                            <option value="fixed">Fixed</option>
                            <option value="accepted_risk">Accepted Risk</option>
                          </select>
                          <span className="text-[#6B7685]">{f.owaspRef}</span>
                          <SeverityText severity={f.severity} />
                        </div>
                      </div>
                      <div className="flex flex-wrap gap-x-4 gap-y-1 text-[#8B95A5]">
                        <span className="break-all">
                          URL:{' '}
                          <span className="font-mono text-[#C8D0DA]">
                            {f.affectedUrl || activeScan.finalUrl}
                          </span>
                        </span>
                        <span>
                          Method:{' '}
                          <span className="text-[#C8D0DA]">
                            {f.detectionMethod || 'Non-destructive HTTP/TLS inspection'}
                          </span>
                        </span>
                        <span className="font-mono">
                          {formatShortTimestamp(f.timestamp || activeScan.timestamp)}
                        </span>
                      </div>
                      <p className="font-mono text-[#C8D0DA] bg-[#0B0D10] border border-[#232931] rounded px-3 py-1.5">
                        {f.evidence}
                      </p>
                      {f.explanation && (
                        <p className="text-[#9AA4B2]">
                          <span className="text-[#C8D0DA] font-medium">Why it matters: </span>
                          {f.explanation}
                        </p>
                      )}
                      <p className="text-[#9AA4B2]">
                        <span className="text-[#3CC28A] font-medium">Remediation: </span>
                        {f.recommendation}
                      </p>
                    </div>
                    );
                  })
                )}
              </div>
            )}

            {activeTab === 'headers' && (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-[#232931] text-[#8B95A5]">
                      <th className="py-2 pr-4 font-medium">Header</th>
                      <th className="py-2 px-4 font-medium">Status</th>
                      <th className="py-2 px-4 font-medium">Observed Value</th>
                      <th className="py-2 pl-4 font-medium">Recommendation</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1E242B]">
                    {activeScan.headers.map((h) => (
                      <tr key={h.name}>
                        <td className="py-2.5 pr-4 font-mono text-[#E6EAEF] whitespace-nowrap">
                          {h.name}
                        </td>
                        <td className="py-2.5 px-4 whitespace-nowrap font-medium">
                          <span
                            className={
                              h.status === 'pass'
                                ? 'text-[#3CC28A]'
                                : h.status === 'warn'
                                  ? 'text-[#D9A441]'
                                  : 'text-[#E06C75]'
                            }
                          >
                            {h.status.toUpperCase()}
                          </span>
                        </td>
                        <td className="py-2.5 px-4 font-mono text-[#9AA4B2] max-w-xs truncate">
                          {h.value || '—'}
                        </td>
                        <td className="py-2.5 pl-4 text-[#C8D0DA]">{h.recommendation}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {activeTab === 'tls' && (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                <div className="p-3.5 rounded bg-[#0B0D10] border border-[#232931] space-y-2">
                  <div className="flex items-center gap-2 text-[#E6EAEF] font-medium">
                    <Lock className="w-3.5 h-3.5 text-[#22A86E]" />
                    <span>HTTPS &amp; Protocol</span>
                  </div>
                  <p className="text-[#8B95A5]">
                    HTTPS:{' '}
                    <span className={activeScan.tls.isHttps ? 'text-[#3CC28A]' : 'text-[#E06C75]'}>
                      {activeScan.tls.isHttps ? 'Enabled' : 'Disabled'}
                    </span>
                  </p>
                  {activeScan.httpsAvailability && !activeScan.tls.isHttps && (
                    <p className="text-[#8B95A5]">
                      HTTPS Probe:{' '}
                      <span
                        className={
                          activeScan.httpsAvailability.available ? 'text-[#3CC28A]' : 'text-[#D9A441]'
                        }
                      >
                        {activeScan.httpsAvailability.available
                          ? `Reachable (HTTP ${activeScan.httpsAvailability.statusCode})`
                          : activeScan.httpsAvailability.error || 'Unavailable'}
                      </span>
                    </p>
                  )}
                  <p className="text-[#8B95A5]">
                    Protocol:{' '}
                    <span className="font-mono text-[#E6EAEF]">
                      {activeScan.tls.protocol ?? '—'}
                    </span>
                  </p>
                  <p className="text-[#8B95A5]">
                    Chain Verified:{' '}
                    <span className="text-[#E6EAEF]">
                      {activeScan.tls.authorized ? 'Yes' : activeScan.tls.error ? 'No' : '—'}
                    </span>
                  </p>
                </div>
                <div className="p-3.5 rounded bg-[#0B0D10] border border-[#232931] space-y-2">
                  <p className="text-[#E6EAEF] font-medium">Certificate Details</p>
                  <p className="text-[#8B95A5]">
                    Subject:{' '}
                    <span className="font-mono text-[#E6EAEF]">
                      {activeScan.tls.subject ?? '—'}
                    </span>
                  </p>
                  <p className="text-[#8B95A5]">
                    Issuer: <span className="text-[#C8D0DA]">{activeScan.tls.issuer ?? '—'}</span>
                  </p>
                  <p className="text-[#8B95A5]">
                    Valid To:{' '}
                    <span className="font-mono text-[#C8D0DA]">
                      {activeScan.tls.validTo ?? '—'}
                    </span>
                  </p>
                  <p className="text-[#8B95A5]">
                    Days Remaining:{' '}
                    <span className="font-mono text-[#E6EAEF]">
                      {typeof activeScan.tls.daysRemaining === 'number'
                        ? `${activeScan.tls.daysRemaining} days`
                        : '—'}
                    </span>
                  </p>
                </div>
              </div>
            )}

            {activeTab === 'redirects' && (
              <div className="space-y-3 text-xs">
                {activeScan.httpsAvailability && (
                  <div className="p-3 rounded bg-[#0B0D10] border border-[#232931] flex flex-wrap gap-x-6 gap-y-1">
                    <span className="text-[#8B95A5]">
                      HTTPS Available:{' '}
                      <span
                        className={
                          activeScan.httpsAvailability.available ? 'text-[#3CC28A]' : 'text-[#E06C75]'
                        }
                      >
                        {activeScan.httpsAvailability.available ? 'Yes' : 'No'}
                      </span>
                    </span>
                    <span className="text-[#8B95A5]">
                      Redirects to HTTPS:{' '}
                      <span className="text-[#E6EAEF]">
                        {activeScan.tls.isHttps || activeScan.httpsAvailability.redirectsToHttps
                          ? 'Yes'
                          : 'No'}
                      </span>
                    </span>
                    <span className="text-[#8B95A5] font-mono break-all">
                      Final URL: <span className="text-[#C8D0DA]">{activeScan.finalUrl}</span>
                    </span>
                  </div>
                )}
                {!activeScan.redirects || activeScan.redirects.length === 0 ? (
                  <p className="text-[#8B95A5]">No HTTP redirects occurred for this target URL.</p>
                ) : (
                  <table className="w-full text-left border-collapse">
                    <thead>
                      <tr className="border-b border-[#232931] text-[#8B95A5]">
                        <th className="py-2 pr-3 font-medium">Status</th>
                        <th className="py-2 px-3 font-medium">From</th>
                        <th className="py-2 px-3 font-medium">To</th>
                        <th className="py-2 pl-3 font-medium">Origin</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#1E242B]">
                      {activeScan.redirects.map((hop, i) => (
                        <tr key={`${hop.fromUrl}-${i}`}>
                          <td className="py-2.5 pr-3 font-mono text-[#E6EAEF]">{hop.statusCode}</td>
                          <td className="py-2.5 px-3 font-mono text-[#9AA4B2] break-all">
                            {hop.fromUrl}
                          </td>
                          <td className="py-2.5 px-3 font-mono text-[#C8D0DA] break-all">
                            {hop.toUrl}
                          </td>
                          <td className="py-2.5 pl-3 text-[#8B95A5] whitespace-nowrap">
                            {hop.crossOrigin ? 'Cross-origin' : 'Same-origin'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            )}

            {activeTab === 'cookies' && (
              <div className="text-xs overflow-x-auto">
                {activeScan.cookies.length === 0 ? (
                  <p className="text-[#8B95A5]">No Set-Cookie headers were returned.</p>
                ) : (
                  <table className="w-full text-left border-collapse">
                    <thead>
                      <tr className="border-b border-[#232931] text-[#8B95A5]">
                        <th className="py-2 pr-4 font-medium">Cookie</th>
                        <th className="py-2 px-4 font-medium">Secure</th>
                        <th className="py-2 px-4 font-medium">HttpOnly</th>
                        <th className="py-2 px-4 font-medium">SameSite</th>
                        <th className="py-2 pl-4 font-medium">Issues</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#1E242B]">
                      {activeScan.cookies.map((c) => (
                        <tr key={c.name}>
                          <td className="py-2.5 pr-4 font-mono text-[#E6EAEF]">{c.name}</td>
                          <td className="py-2.5 px-4">{c.secure ? 'Yes' : 'No'}</td>
                          <td className="py-2.5 px-4">{c.httpOnly ? 'Yes' : 'No'}</td>
                          <td className="py-2.5 px-4 font-mono">{c.sameSite}</td>
                          <td className="py-2.5 pl-4 text-[#D9A441]">
                            {c.issues.length > 0 ? c.issues.join(' · ') : 'None'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            )}

            {activeTab === 'robots' && (
              <div className="space-y-3 text-xs">
                {!activeScan.robotsTxt ? (
                  <p className="text-[#8B95A5]">
                    robots.txt data was not captured for this earlier assessment.
                  </p>
                ) : (
                  <>
                    <div className="p-3 rounded bg-[#0B0D10] border border-[#232931] flex flex-wrap gap-x-6 gap-y-1">
                      <span className="text-[#8B95A5]">
                        Present:{' '}
                        <span className={activeScan.robotsTxt.present ? 'text-[#3CC28A]' : 'text-[#9AA4B2]'}>
                          {activeScan.robotsTxt.present ? 'Yes' : 'No'}
                        </span>
                      </span>
                      <span className="text-[#8B95A5] font-mono">
                        Status: <span className="text-[#E6EAEF]">{activeScan.robotsTxt.statusCode ?? '—'}</span>
                      </span>
                      <span className="text-[#8B95A5] font-mono break-all">
                        {activeScan.robotsTxt.url}
                      </span>
                    </div>
                    {activeScan.robotsTxt.sensitivePathsMentioned.length > 0 && (
                      <div className="space-y-1">
                        <p className="text-[#D9A441] font-medium">Sensitive-looking disallowed paths</p>
                        <p className="font-mono text-[#C8D0DA] bg-[#0B0D10] border border-[#232931] rounded px-3 py-2">
                          {activeScan.robotsTxt.sensitivePathsMentioned.join(', ')}
                        </p>
                      </div>
                    )}
                    {activeScan.robotsTxt.disallowedPaths.length > 0 ? (
                      <div className="space-y-1">
                        <p className="text-[#8B95A5] font-medium">
                          Disallowed paths ({activeScan.robotsTxt.disallowedPaths.length})
                        </p>
                        <div className="font-mono text-[#9AA4B2] bg-[#0B0D10] border border-[#232931] rounded px-3 py-2 max-h-40 overflow-y-auto space-y-0.5">
                          {activeScan.robotsTxt.disallowedPaths.map((p) => (
                            <div key={p}>{p}</div>
                          ))}
                        </div>
                      </div>
                    ) : (
                      <p className="text-[#8B95A5]">No Disallow entries recorded.</p>
                    )}
                    {activeScan.robotsTxt.sitemaps.length > 0 && (
                      <div className="space-y-1">
                        <p className="text-[#8B95A5] font-medium">Sitemaps</p>
                        <div className="font-mono text-[#C8D0DA] space-y-0.5">
                          {activeScan.robotsTxt.sitemaps.map((s) => (
                            <div key={s}>{s}</div>
                          ))}
                        </div>
                      </div>
                    )}
                  </>
                )}
              </div>
            )}

            {activeTab === 'crawl' && (
              <div className="overflow-x-auto text-xs">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-[#232931] text-[#8B95A5]">
                      <th className="py-2 pr-4 font-medium">URL</th>
                      <th className="py-2 px-3 font-medium">Depth</th>
                      <th className="py-2 px-3 font-medium">Status</th>
                      <th className="py-2 px-3 font-medium">Type</th>
                      <th className="py-2 pl-3 font-medium">Title</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1E242B]">
                    {activeScan.crawledPages.map((p) => (
                      <tr key={p.url}>
                        <td className="py-2.5 pr-4 font-mono text-[#E6EAEF] max-w-md truncate">
                          {p.url}
                        </td>
                        <td className="py-2.5 px-3 font-mono text-[#8B95A5]">{p.depth ?? 0}</td>
                        <td className="py-2.5 px-3 font-mono text-[#C8D0DA]">{p.statusCode}</td>
                        <td className="py-2.5 px-3 text-[#8B95A5]">{p.contentType}</td>
                        <td className="py-2.5 pl-3 text-[#C8D0DA] truncate max-w-xs">{p.title}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </section>
      )}

      {/* Saved Local Website Assessments */}
      {scans.length > 0 && (
        <section className="bg-[#13171C] border border-[#232931] rounded-md overflow-hidden">
          <div className="px-4 py-3 border-b border-[#232931]">
            <h2 className="text-sm font-semibold text-[#E6EAEF]">
              Saved Website Assessments ({scans.length})
            </h2>
          </div>
          <div className="divide-y divide-[#1E242B]">
            {scans.slice(0, 8).map((scan) => (
              <div
                key={scan.id}
                className="px-4 py-2.5 flex items-center justify-between gap-4 hover:bg-[#191F26]/60"
              >
                <button
                  type="button"
                  onClick={() => {
                    setActiveScan(scan);
                    setAiAnalysis(null);
                    setAiError(null);
                  }}
                  className="text-left min-w-0 flex-1"
                >
                  <p className="text-xs font-mono text-[#E6EAEF] truncate">
                    {scan.hostname}
                    <span className="text-[#6B7685] ml-2">{scan.id}</span>
                  </p>
                  <p className="text-[11px] text-[#6B7685]">
                    Grade {scan.grade} ({scan.score}/100) · {scan.findings.length} findings ·{' '}
                    {formatShortTimestamp(scan.timestamp)}
                  </p>
                </button>
                <button
                  type="button"
                  onClick={() => setPendingDeleteId(scan.id)}
                  aria-label={`Delete assessment ${scan.id}`}
                  className="p-1.5 text-[#6B7685] hover:text-[#E06C75] rounded"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </div>
            ))}
          </div>
        </section>
      )}

      <ConfirmDialog
        open={pendingDeleteId !== null}
        title="Delete Website Assessment"
        description={`Permanently delete assessment ${pendingDeleteId ?? ''} from your local SQLite database? This action cannot be undone.`}
        confirmLabel="Delete"
        variant="danger"
        onCancel={() => setPendingDeleteId(null)}
        onConfirm={() => {
          if (pendingDeleteId) {
            onDeleteScan(pendingDeleteId);
            if (activeScan?.id === pendingDeleteId) setActiveScan(null);
          }
          setPendingDeleteId(null);
        }}
      />
    </div>
  );
}

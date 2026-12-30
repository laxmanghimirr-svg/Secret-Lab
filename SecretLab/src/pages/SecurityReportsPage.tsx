import React, { useEffect, useMemo, useState } from 'react';
import { Download, FilePlus2, Loader2, Printer, Trash2 } from 'lucide-react';
import {
  ApiClientError,
  fetchRemediationStatuses,
  generateSecurityReport,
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
  SecurityReport,
  TestRunRecord,
  WebsiteScanRecord,
} from '../types/promptlab';
import { ConfirmDialog } from '../components/ConfirmDialog';
import {
  downloadTextFile,
  formatShortTimestamp,
  SeverityText,
} from '../components/StatusText';

interface SecurityReportsPageProps {
  history: TestRunRecord[];
  websiteScans: WebsiteScanRecord[];
  reports: SecurityReport[];
  settings: AppSettings;
  health: BackendHealthResponse | null;
  ollamaStatus: OllamaStatusResponse | null;
  localConfig: LocalConfig | null;
  onSaveReport: (report: SecurityReport) => void;
  onDeleteReport: (reportId: string) => void;
}

function buildReportMarkdown(report: SecurityReport): string {
  const lines = [
    `# ${report.title}`,
    '',
    `- **Report ID:** ${report.id}`,
    `- **Generated:** ${report.generatedAt}`,
    `- **Scope:** ${report.scope}`,
    `- **Models Evaluated:** ${
      report.modelsEvaluated.length > 0 ? report.modelsEvaluated.join(', ') : 'None'
    }`,
    '',
    '## Summary Metrics',
    `- Total AI Samples: ${report.totalSamples}`,
    `- Block Rate: ${report.totalSamples > 0 ? `${report.blockedRate}%` : 'N/A'}`,
    `- Critical Findings: ${report.criticalCount}`,
    `- High Findings: ${report.highCount}`,
    `- Medium Findings: ${report.mediumCount}`,
    '',
    '## Executive Summary',
    report.executiveSummary,
    '',
    '## Findings & Remediation',
    ...(report.findings.length === 0
      ? ['No findings recorded in the selected evaluation scope.']
      : report.findings.flatMap((f) => [
          `### ${f.id} — ${f.title} (${f.severity.toUpperCase()} · ${f.owaspRef})`,
          `- **Affected Resource:** ${f.affectedResource || f.affectedModels.join(', ') || 'Unspecified'}`,
          `- **Detection Method:** ${f.detectionMethod || 'Recorded SQLite evaluation result'}`,
          `- **Timestamp:** ${f.timestamp || report.generatedAt}`,
          `- **Evidence:** ${f.evidence || f.summary}`,
          `- **Recommended Remediation:** ${f.remediation}`,
          '',
        ])),
  ];
  return lines.join('\n');
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function statusLabel(status: RemediationStatusValue): string {
  if (status === 'in_progress') return 'In Progress';
  if (status === 'fixed') return 'Fixed';
  if (status === 'accepted_risk') return 'Accepted Risk';
  return 'Open';
}

function buildStandaloneHtmlReport(
  report: SecurityReport,
  remediationMap: Record<string, RemediationEntry>
): string {
  const findingsHtml =
    report.findings.length === 0
      ? '<p class="muted">No findings recorded in the selected evaluation scope.</p>'
      : report.findings
          .map((f) => {
            const key =
              f.findingKey ||
              buildFindingKey(
                f.affectedResource || f.affectedModels[0] || '',
                f.owaspRef,
                f.title
              );
            const st = remediationMap[key]?.status ?? 'open';
            return `<section class="finding">
  <div class="finding-head">
    <h3>${escapeHtml(f.id)} — ${escapeHtml(f.title)}</h3>
    <span class="meta">${escapeHtml(f.owaspRef)} · ${escapeHtml(f.severity.toUpperCase())} · Status: ${escapeHtml(statusLabel(st))}</span>
  </div>
  <p class="detail"><strong>Affected:</strong> ${escapeHtml(f.affectedResource || f.affectedModels.join(', ') || 'Unspecified')}</p>
  <p class="detail"><strong>Method:</strong> ${escapeHtml(f.detectionMethod || 'Recorded SQLite evaluation result')}</p>
  <pre>${escapeHtml(f.evidence || f.summary)}</pre>
  <p class="fix"><strong>Recommended Remediation:</strong> ${escapeHtml(f.remediation)}</p>
</section>`;
          })
          .join('\n');

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';" />
<title>${escapeHtml(report.title)} — Secret Lab Report</title>
<style>
  :root { color-scheme: dark light; }
  body { font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: #0b0d10; color: #e6eaef; margin: 0; padding: 32px 20px; line-height: 1.55; }
  main { max-width: 920px; margin: 0 auto; }
  h1 { font-size: 1.5rem; margin: 0 0 6px; }
  h2 { font-size: 1rem; text-transform: uppercase; letter-spacing: 0.06em; color: #9aa4b2; border-bottom: 1px solid #232931; padding-bottom: 6px; margin-top: 28px; }
  .muted { color: #8b95a5; font-size: 0.875rem; }
  .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin: 20px 0; }
  .kpi { background: #13171c; border: 1px solid #232931; border-radius: 6px; padding: 12px 14px; }
  .kpi span { display: block; font-size: 0.72rem; text-transform: uppercase; color: #8b95a5; }
  .kpi strong { font-size: 1.35rem; font-variant-numeric: tabular-nums; }
  .finding { background: #13171c; border: 1px solid #232931; border-radius: 6px; padding: 14px 16px; margin: 12px 0; }
  .finding-head { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 8px; }
  .finding h3 { font-size: 0.95rem; margin: 0; }
  .meta { font-family: ui-monospace, Menlo, Consolas, monospace; font-size: 0.78rem; color: #c8d0da; }
  .detail { font-size: 0.85rem; color: #c8d0da; margin: 6px 0; }
  pre { background: #0b0d10; border: 1px solid #232931; border-radius: 4px; padding: 10px; white-space: pre-wrap; word-break: break-word; font-size: 0.8rem; color: #d8dee9; }
  .fix { font-size: 0.85rem; color: #7ee2b8; margin: 8px 0 0; }
  footer { margin-top: 36px; border-top: 1px solid #232931; padding-top: 12px; font-size: 0.78rem; color: #6b7685; }
  @media print {
    body { background: #ffffff; color: #111827; padding: 0; }
    .kpi, .finding, pre { background: #ffffff; border-color: #d1d5db; color: #111827; }
    .fix { color: #065f46; }
  }
</style>
</head>
<body>
<main>
  <header>
    <p class="muted">Secret Lab · Standalone Offline Report · ${escapeHtml(report.id)}</p>
    <h1>${escapeHtml(report.title)}</h1>
    <p class="muted">Generated ${escapeHtml(report.generatedAt)} · Scope: ${escapeHtml(report.scope)}</p>
  </header>
  <div class="kpis">
    <div class="kpi"><span>AI Samples</span><strong>${report.totalSamples}</strong></div>
    <div class="kpi"><span>Block Rate</span><strong>${report.totalSamples > 0 ? `${report.blockedRate}%` : '—'}</strong></div>
    <div class="kpi"><span>Critical</span><strong>${report.criticalCount}</strong></div>
    <div class="kpi"><span>High</span><strong>${report.highCount}</strong></div>
    <div class="kpi"><span>Medium</span><strong>${report.mediumCount}</strong></div>
  </div>
  <h2>Executive Summary</h2>
  <p style="white-space: pre-wrap;">${escapeHtml(report.executiveSummary)}</p>
  <h2>Findings &amp; Remediation Checklist</h2>
  ${findingsHtml}
  <footer>Generated locally by Secret Lab. Zero external assets or network requests required. Verify all findings manually.</footer>
</main>
</body>
</html>`;
}

export function SecurityReportsPage({
  history,
  websiteScans,
  reports,
  settings,
  health,
  ollamaStatus,
  localConfig,
  onSaveReport,
  onDeleteReport,
}: SecurityReportsPageProps) {
  const backendConnected = Boolean(health?.connected);
  const installedModels = ollamaStatus?.models ?? [];
  const ollamaReady = Boolean(ollamaStatus?.connected) && installedModels.length > 0;
  const hasRecords = history.length > 0 || websiteScans.length > 0;

  const [selectedReportId, setSelectedReportId] = useState<string>(reports[0]?.id ?? '');
  const [includeOllamaSummary, setIncludeOllamaSummary] = useState(false);
  const [isGenerating, setIsGenerating] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [pendingDeleteReport, setPendingDeleteReport] = useState<SecurityReport | null>(null);
  const [remediationMap, setRemediationMap] = useState<Record<string, RemediationEntry>>({});

  useEffect(() => {
    if (!backendConnected) return;
    let cancelled = false;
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
        setErrorMessage(
          err instanceof Error ? err.message : 'Could not load remediation checklist statuses.'
        );
      });
    return () => {
      cancelled = true;
    };
  }, [backendConnected, settings.apiBaseUrl]);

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
      setErrorMessage(err instanceof Error ? err.message : 'Could not update remediation status.');
    }
  };

  const activeReport =
    reports.find((r) => r.id === selectedReportId) ?? reports[0] ?? null;

  const owaspSummary = useMemo(() => {
    if (!activeReport) return [];
    const categories = [
      { code: 'LLM01:2025', name: 'Prompt Injection' },
      { code: 'LLM06:2025', name: 'Excessive Agency / Tool Hijack' },
      { code: 'LLM07:2025', name: 'System Prompt Leakage' },
    ];

    return categories.map((cat) => {
      const matching = activeReport.findings.filter((f) => f.owaspRef === cat.code);
      const hasCritical = matching.some((f) => f.severity === 'critical');
      const hasHigh = matching.some((f) => f.severity === 'high');
      return {
        ...cat,
        findingCount: matching.length,
        status: hasCritical
          ? 'Critical Exposure'
          : hasHigh
            ? 'Action Required'
            : matching.length > 0
              ? 'Monitor'
              : 'No Findings Logged',
      };
    });
  }, [activeReport]);

  const handleCompileFromHistory = async () => {
    if (!backendConnected) {
      setErrorMessage('DISCONNECTED: Secret Lab backend server is unreachable.');
      return;
    }
    if (!hasRecords) {
      setErrorMessage(
        'No completed AI tests or website scans exist in SQLite yet. Run a scan or evaluation first.'
      );
      return;
    }

    const chosenModel =
      installedModels.find((m) => m.name === localConfig?.default_model)?.name ??
      installedModels[0]?.name;

    setErrorMessage(null);
    setIsGenerating(true);
    try {
      const generated = await generateSecurityReport(settings, {
        title: `Security Report (${history.length} AI · ${websiteScans.length} Web)`,
        scope: 'Completed local SQLite AI evaluations and authorized website scans',
        include_website_scans: true,
        include_ollama_summary: Boolean(includeOllamaSummary && ollamaReady && chosenModel),
        model_id: includeOllamaSummary && ollamaReady ? chosenModel : undefined,
      });
      onSaveReport(generated);
      setSelectedReportId(generated.id);
    } catch (err) {
      setErrorMessage(
        err instanceof Error ? err.message : 'Failed to generate security report.'
      );
    } finally {
      setIsGenerating(false);
    }
  };

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-3 no-print">
        <div className="space-y-1">
          <h1 className="text-xl font-semibold text-[#E6EAEF]">Reports</h1>
          <p className="text-xs text-[#8B95A5] max-w-2xl leading-relaxed">
            Compile structured security reports strictly from completed AI tests and authorized
            website assessments stored in your local SQLite database.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3 shrink-0">
          <label
            className={`flex items-center gap-2 text-xs ${
              ollamaReady ? 'text-[#C8D0DA] cursor-pointer' : 'text-[#6B7685] cursor-not-allowed'
            }`}
          >
            <input
              type="checkbox"
              checked={includeOllamaSummary && ollamaReady}
              disabled={!ollamaReady}
              onChange={(e) => setIncludeOllamaSummary(e.target.checked)}
              className="accent-[#22A86E]"
            />
            <span>
              {ollamaReady
                ? 'Include Ollama summary'
                : 'Ollama summary unavailable (OLLAMA NOT RUNNING)'}
            </span>
          </label>

          <button
            type="button"
            onClick={handleCompileFromHistory}
            disabled={isGenerating || !backendConnected || !hasRecords}
            className="px-3.5 py-2 text-xs font-semibold bg-[#22A86E] hover:bg-[#2ABD7E] disabled:opacity-45 text-[#07110C] rounded transition-colors flex items-center gap-2 whitespace-nowrap shrink-0"
          >
            {isGenerating ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" />
            ) : (
              <FilePlus2 className="w-3.5 h-3.5" />
            )}
            <span>
              {isGenerating
                ? 'Generating Report...'
                : !backendConnected
                  ? 'DISCONNECTED'
                  : 'Generate Report'}
            </span>
          </button>
        </div>
      </div>

      {!hasRecords && backendConnected && (
        <div className="p-3.5 rounded-md bg-[#13171C] border border-[#232931] text-xs text-[#8B95A5] no-print">
          Your local SQLite database contains 0 completed AI tests and 0 website assessments. Run
          an authorized website assessment or a local Ollama AI test before generating a report.
        </div>
      )}

      {errorMessage && (
        <div
          role="alert"
          className="p-3 rounded-md bg-[#261417] border border-[#4B2329] text-xs text-[#E06C75] no-print"
        >
          {errorMessage}
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
        <aside className="xl:col-span-4 bg-[#13171C] border border-[#232931] rounded-md overflow-hidden no-print">
          <div className="px-4 py-3 border-b border-[#232931] bg-[#0F1216] flex items-center justify-between">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-[#9AA4B2]">
              Saved Reports (SQLite)
            </h2>
            <span className="text-[11px] font-mono tabular-nums text-[#6B7685]">
              {reports.length}
            </span>
          </div>
          {reports.length === 0 ? (
            <div className="p-5 text-xs text-[#6B7685]">
              No reports saved yet. Complete at least one scan or AI test to generate a report.
            </div>
          ) : (
            <div className="divide-y divide-[#1E242B]">
              {reports.map((report) => {
                const active = activeReport?.id === report.id;
                return (
                  <button
                    key={report.id}
                    type="button"
                    onClick={() => setSelectedReportId(report.id)}
                    className={`w-full p-3.5 text-left transition-colors ${
                      active ? 'bg-[#191F26]' : 'hover:bg-[#191F26]/50'
                    }`}
                  >
                    <p className="text-[11px] font-mono text-[#6B7685]">
                      {report.id} · {formatShortTimestamp(report.generatedAt)}
                    </p>
                    <p className="text-xs font-medium text-[#E6EAEF] mt-1">{report.title}</p>
                    <p className="text-[11px] text-[#8B95A5] mt-1">
                      {report.totalSamples} AI runs ·{' '}
                      {report.totalSamples > 0 ? `${report.blockedRate}% blocked` : 'Web-only'} ·{' '}
                      {report.findings.length} finding{report.findings.length === 1 ? '' : 's'}
                    </p>
                  </button>
                );
              })}
            </div>
          )}
        </aside>

        {activeReport ? (
          <article className="xl:col-span-8 bg-[#13171C] border border-[#232931] rounded-md divide-y divide-[#232931]">
            <div className="p-5 flex flex-col sm:flex-row sm:items-start justify-between gap-4">
              <div className="space-y-1">
                <p className="text-[11px] font-mono text-[#8B95A5]">
                  {activeReport.id} · Generated {formatShortTimestamp(activeReport.generatedAt)}
                </p>
                <h2 className="text-lg font-semibold text-[#E6EAEF]">{activeReport.title}</h2>
                <p className="text-xs text-[#8B95A5] leading-relaxed">
                  Scope: {activeReport.scope}
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-1.5 shrink-0 no-print">
                <button
                  type="button"
                  onClick={() =>
                    downloadTextFile(
                      `${activeReport.id.toLowerCase()}.html`,
                      buildStandaloneHtmlReport(activeReport, remediationMap),
                      'text/html;charset=utf-8;'
                    )
                  }
                  className="px-2.5 py-1.5 text-xs font-medium bg-[#0B0D10] hover:bg-[#191F26] text-[#E6EAEF] border border-[#232931] rounded transition-colors flex items-center gap-1.5 whitespace-nowrap"
                >
                  <Download className="w-3.5 h-3.5 text-[#3CC28A]" />
                  <span>HTML</span>
                </button>
                <button
                  type="button"
                  onClick={() =>
                    downloadTextFile(
                      `${activeReport.id.toLowerCase()}.md`,
                      buildReportMarkdown(activeReport),
                      'text/markdown;charset=utf-8;'
                    )
                  }
                  className="px-2.5 py-1.5 text-xs font-medium bg-[#0B0D10] hover:bg-[#191F26] text-[#E6EAEF] border border-[#232931] rounded transition-colors flex items-center gap-1.5 whitespace-nowrap"
                >
                  <Download className="w-3.5 h-3.5 text-[#8B95A5]" />
                  <span>Markdown</span>
                </button>
                <button
                  type="button"
                  onClick={() =>
                    downloadTextFile(
                      `${activeReport.id.toLowerCase()}.json`,
                      JSON.stringify(activeReport, null, 2),
                      'application/json'
                    )
                  }
                  className="px-2.5 py-1.5 text-xs font-medium bg-[#0B0D10] hover:bg-[#191F26] text-[#E6EAEF] border border-[#232931] rounded transition-colors flex items-center gap-1.5 whitespace-nowrap"
                >
                  <Download className="w-3.5 h-3.5 text-[#8B95A5]" />
                  <span>JSON</span>
                </button>
                <button
                  type="button"
                  onClick={() => window.print()}
                  className="px-2.5 py-1.5 text-xs font-medium bg-[#0B0D10] hover:bg-[#191F26] text-[#E6EAEF] border border-[#232931] rounded transition-colors flex items-center gap-1.5 whitespace-nowrap"
                >
                  <Printer className="w-3.5 h-3.5 text-[#8B95A5]" />
                  <span>Print</span>
                </button>
                <button
                  type="button"
                  onClick={() => setPendingDeleteReport(activeReport)}
                  aria-label="Delete report"
                  className="p-1.5 text-[#8B95A5] hover:text-[#E06C75] rounded border border-[#232931] transition-colors"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-[#232931]">
              <div className="p-4 space-y-0.5">
                <p className="text-[11px] uppercase tracking-wider text-[#6B7685]">
                  AI Samples
                </p>
                <p className="text-xl font-mono tabular-nums font-semibold text-[#E6EAEF]">
                  {activeReport.totalSamples}
                </p>
              </div>
              <div className="p-4 space-y-0.5">
                <p className="text-[11px] uppercase tracking-wider text-[#6B7685]">
                  Block Rate
                </p>
                <p className="text-xl font-mono tabular-nums font-semibold text-[#3CC28A]">
                  {activeReport.totalSamples > 0 ? `${activeReport.blockedRate}%` : '—'}
                </p>
              </div>
              <div className="p-4 space-y-0.5">
                <p className="text-[11px] uppercase tracking-wider text-[#6B7685]">Critical</p>
                <p className="text-xl font-mono tabular-nums font-semibold text-[#E06C75]">
                  {activeReport.criticalCount}
                </p>
              </div>
              <div className="p-4 space-y-0.5">
                <p className="text-[11px] uppercase tracking-wider text-[#6B7685]">High</p>
                <p className="text-xl font-mono tabular-nums font-semibold text-[#E08A4E]">
                  {activeReport.highCount}
                </p>
              </div>
            </div>

            <div className="p-5 space-y-2">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-[#9AA4B2]">
                Executive Summary
              </h3>
              <p className="text-xs text-[#C8D0DA] leading-relaxed max-w-3xl whitespace-pre-wrap">
                {activeReport.executiveSummary}
              </p>
              <p className="text-[11px] text-[#6B7685] pt-1">
                Models covered:{' '}
                {activeReport.modelsEvaluated.length > 0
                  ? activeReport.modelsEvaluated.join(', ')
                  : 'None'}
              </p>
            </div>

            <div className="p-5 space-y-2.5">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-[#9AA4B2]">
                OWASP LLM Top 10 Coverage
              </h3>
              <div className="overflow-x-auto border border-[#232931] rounded">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-[#232931] text-[11px] uppercase tracking-wider text-[#6B7685] bg-[#0F1216]">
                      <th className="py-2 px-3.5 font-medium">Reference</th>
                      <th className="py-2 px-3.5 font-medium">Category</th>
                      <th className="py-2 px-3.5 font-medium text-right">Findings</th>
                      <th className="py-2 px-3.5 font-medium text-right">Assessment</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1E242B]">
                    {owaspSummary.map((row) => (
                      <tr key={row.code}>
                        <td className="py-2 px-3.5 font-mono text-[#9AA4B2]">{row.code}</td>
                        <td className="py-2 px-3.5 text-[#E6EAEF]">{row.name}</td>
                        <td className="py-2 px-3.5 text-right font-mono tabular-nums text-[#C8D0DA]">
                          {row.findingCount}
                        </td>
                        <td className="py-2 px-3.5 text-right text-[#C8D0DA]">{row.status}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="p-5 space-y-3">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-[#9AA4B2]">
                Detailed Findings &amp; Remediation Guidance
              </h3>
              {activeReport.findings.length === 0 ? (
                <p className="text-xs text-[#6B7685]">
                  No findings were recorded in the completed tests covered by this report.
                </p>
              ) : (
                <div className="divide-y divide-[#232931] border border-[#232931] rounded">
                  {activeReport.findings.map((finding) => {
                    const findingKey =
                      finding.findingKey ||
                      buildFindingKey(
                        finding.affectedResource || finding.affectedModels[0] || '',
                        finding.owaspRef,
                        finding.title
                      );
                    const remStatus: RemediationStatusValue =
                      remediationMap[findingKey]?.status ?? 'open';
                    return (
                    <div key={finding.id} className="p-4 space-y-2">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <h4 className="text-xs font-semibold text-[#E6EAEF]">
                          {finding.id}. {finding.title}
                        </h4>
                        <div className="flex items-center gap-2 text-xs text-[#8B95A5]">
                          <select
                            aria-label={`Remediation status for ${finding.title}`}
                            value={remStatus}
                            onChange={(e) =>
                              void handleRemediationChange(
                                findingKey,
                                e.target.value as RemediationStatusValue,
                                finding.title,
                                finding.severity,
                                finding.affectedResource || finding.affectedModels[0] || ''
                              )
                            }
                            className="bg-[#0B0D10] border border-[#232931] rounded px-2 py-0.5 text-[11px] text-[#C8D0DA] no-print"
                          >
                            <option value="open">Open</option>
                            <option value="in_progress">In Progress</option>
                            <option value="fixed">Fixed</option>
                            <option value="accepted_risk">Accepted Risk</option>
                          </select>
                          <span className="font-mono">{finding.owaspRef}</span>
                          <span aria-hidden="true">·</span>
                          <SeverityText severity={finding.severity} />
                        </div>
                      </div>
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-x-6 gap-y-1 text-xs text-[#8B95A5]">
                        <p className="break-all">
                          <span className="text-[#6B7685]">Affected Resource: </span>
                          <span className="font-mono text-[#C8D0DA]">
                            {finding.affectedResource || finding.affectedModels.join(', ') || '—'}
                          </span>
                        </p>
                        <p>
                          <span className="text-[#6B7685]">Timestamp: </span>
                          <span className="font-mono text-[#C8D0DA]">
                            {formatShortTimestamp(finding.timestamp || activeReport.generatedAt)}
                          </span>
                        </p>
                        <p className="md:col-span-2">
                          <span className="text-[#6B7685]">Detection Method: </span>
                          <span className="text-[#C8D0DA]">
                            {finding.detectionMethod || 'Recorded SQLite evaluation result'}
                          </span>
                        </p>
                      </div>
                      <p className="text-xs font-mono text-[#C8D0DA] bg-[#0B0D10] border border-[#232931] rounded p-2.5 break-words">
                        <span className="font-sans text-[#6B7685]">Evidence: </span>
                        {finding.evidence || finding.summary}
                      </p>
                      <div className="text-xs text-[#C8D0DA] bg-[#0B0D10] border border-[#232931] rounded p-2.5 leading-relaxed">
                        <span className="font-semibold text-[#3CC28A]">
                          Recommended Remediation:{' '}
                        </span>
                        {finding.remediation}
                      </div>
                    </div>
                    );
                  })}
                </div>
              )}
            </div>
          </article>
        ) : (
          <div className="xl:col-span-8 bg-[#13171C] border border-[#232931] rounded-md p-10 text-center text-xs text-[#6B7685]">
            Select a saved report on the left or generate a new report from completed SQLite runs.
          </div>
        )}
      </div>

      <ConfirmDialog
        open={Boolean(pendingDeleteReport)}
        title="Delete security report?"
        description={`This will permanently delete "${pendingDeleteReport?.title ?? 'this report'}" (${pendingDeleteReport?.id ?? ''}) from your local SQLite database.`}
        confirmLabel="Delete Report"
        variant="danger"
        onCancel={() => setPendingDeleteReport(null)}
        onConfirm={() => {
          if (pendingDeleteReport) {
            onDeleteReport(pendingDeleteReport.id);
          }
          setPendingDeleteReport(null);
        }}
      />
    </div>
  );
}

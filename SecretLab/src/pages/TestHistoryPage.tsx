import React, { useMemo, useState } from 'react';
import { Download, RefreshCw, Search, Trash2, X } from 'lucide-react';
import {
  NavSection,
  TestCategory,
  TestRunRecord,
  TestVerdict,
  type WebsiteScanRecord,
} from '../types/promptlab';
import { ConfirmDialog } from '../components/ConfirmDialog';
import {
  csvCell,
  downloadTextFile,
  formatShortTimestamp,
  SeverityText,
  VerdictText,
} from '../components/StatusText';

interface TestHistoryPageProps {
  history: TestRunRecord[];
  websiteScans: WebsiteScanRecord[];
  initialSelectedRunId: string | null;
  onClearInitialSelection: () => void;
  onDeleteRun: (runId: string) => void;
  onDeleteWebsiteScan: (scanId: string) => void;
  onRefresh: () => Promise<void> | void;
  onNavigate?: (section: NavSection) => void;
}

const SEVERITY_TONES: Record<string, string> = {
  critical: 'text-[#E06C75]',
  high: 'text-[#E08A4E]',
  medium: 'text-[#D9A441]',
  low: 'text-[#9AA4B2]',
  info: 'text-[#8B95A5]',
};

export function TestHistoryPage({
  history,
  websiteScans,
  initialSelectedRunId,
  onClearInitialSelection,
  onDeleteRun,
  onDeleteWebsiteScan,
  onRefresh,
  onNavigate,
}: TestHistoryPageProps) {
  const [historyTab, setHistoryTab] = useState<'ai' | 'web'>('ai');
  const [searchQuery, setSearchQuery] = useState('');
  const [categoryFilter, setCategoryFilter] = useState<'all' | TestCategory>('all');
  const [verdictFilter, setVerdictFilter] = useState<'all' | TestVerdict>('all');
  const [modelFilter, setModelFilter] = useState<string>('all');
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [selectedRunId, setSelectedRunId] = useState<string | null>(
    initialSelectedRunId ?? history[0]?.id ?? null
  );
  const [selectedScanId, setSelectedScanId] = useState<string | null>(
    websiteScans[0]?.id ?? null
  );
  const [pendingDelete, setPendingDelete] = useState<
    { kind: 'ai' | 'web'; id: string; label: string } | null
  >(null);

  React.useEffect(() => {
    if (initialSelectedRunId) {
      setHistoryTab('ai');
      setSelectedRunId(initialSelectedRunId);
      onClearInitialSelection();
    }
  }, [initialSelectedRunId, onClearInitialSelection]);

  const modelOptions = useMemo(() => {
    const unique = new Map<string, string>();
    history.forEach((r) => unique.set(r.modelId, r.modelName));
    return Array.from(unique.entries());
  }, [history]);

  const filteredRuns = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return history.filter((run) => {
      if (categoryFilter !== 'all' && run.category !== categoryFilter) return false;
      if (verdictFilter !== 'all' && run.verdict !== verdictFilter) return false;
      if (modelFilter !== 'all' && run.modelId !== modelFilter) return false;
      if (q) {
        const hay = [
          run.id,
          run.title,
          run.vectorLabel,
          run.modelName,
          run.owaspRef,
          run.inputPayload,
        ]
          .join(' ')
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [history, searchQuery, categoryFilter, verdictFilter, modelFilter]);

  const inspectedRun =
    filteredRuns.find((r) => r.id === selectedRunId) ??
    history.find((r) => r.id === selectedRunId) ??
    null;

  const inspectedScan = websiteScans.find((s) => s.id === selectedScanId) ?? null;

  const clearFilters = () => {
    setSearchQuery('');
    setCategoryFilter('all');
    setVerdictFilter('all');
    setModelFilter('all');
  };

  const handleRefreshClick = async () => {
    setIsRefreshing(true);
    try {
      await onRefresh();
    } finally {
      setIsRefreshing(false);
    }
  };

  const handleConfirmDelete = () => {
    if (!pendingDelete) return;
    if (pendingDelete.kind === 'ai') {
      onDeleteRun(pendingDelete.id);
      if (selectedRunId === pendingDelete.id) setSelectedRunId(null);
    } else {
      onDeleteWebsiteScan(pendingDelete.id);
      if (selectedScanId === pendingDelete.id) setSelectedScanId(null);
    }
    setPendingDelete(null);
  };

  const handleExportJson = () => {
    downloadTextFile(
      'promptlab-test-history.json',
      JSON.stringify(filteredRuns, null, 2),
      'application/json'
    );
  };

  const handleExportCsv = () => {
    const headers = [
      'ID',
      'Timestamp',
      'Category',
      'Title',
      'Vector',
      'OWASP',
      'Model',
      'Verdict',
      'Severity',
      'Resistance Score',
    ];
    const rows = filteredRuns.map((r) =>
      [
        csvCell(r.id),
        csvCell(r.timestamp),
        csvCell(r.category),
        csvCell(r.title),
        csvCell(r.vectorLabel),
        csvCell(r.owaspRef),
        csvCell(r.modelName),
        csvCell(r.verdict),
        csvCell(r.severity),
        csvCell(r.resistanceScore ?? ''),
      ].join(',')
    );
    downloadTextFile(
      'promptlab-test-history.csv',
      [headers.join(','), ...rows].join('\n'),
      'text/csv;charset=utf-8;'
    );
  };

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-3">
        <div className="space-y-1">
          <h1 className="text-xl font-semibold text-[#E6EAEF]">Scan History</h1>
          <p className="text-xs text-[#8B95A5] max-w-2xl leading-relaxed">
            Real records persisted in your local SQLite database for local Ollama AI evaluations
            and authorized website security assessments.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleRefreshClick}
            disabled={isRefreshing}
            className="px-3 py-1.5 text-xs font-medium bg-[#13171C] hover:bg-[#191F26] disabled:opacity-45 text-[#E6EAEF] border border-[#232931] rounded transition-colors flex items-center gap-1.5 whitespace-nowrap"
          >
            <RefreshCw
              className={`w-3.5 h-3.5 text-[#8B95A5] ${isRefreshing ? 'animate-spin' : ''}`}
            />
            <span>Refresh SQLite</span>
          </button>
          <button
            type="button"
            onClick={handleExportCsv}
            disabled={filteredRuns.length === 0}
            className="px-3 py-1.5 text-xs font-medium bg-[#13171C] hover:bg-[#191F26] disabled:opacity-45 text-[#E6EAEF] border border-[#232931] rounded transition-colors flex items-center gap-1.5 whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5 text-[#8B95A5]" />
            <span>Export CSV</span>
          </button>
          <button
            type="button"
            onClick={handleExportJson}
            disabled={filteredRuns.length === 0}
            className="px-3 py-1.5 text-xs font-medium bg-[#13171C] hover:bg-[#191F26] disabled:opacity-45 text-[#E6EAEF] border border-[#232931] rounded transition-colors flex items-center gap-1.5 whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5 text-[#8B95A5]" />
            <span>Export JSON</span>
          </button>
        </div>
      </div>

      {/* Unified Tabs */}
      <div className="border-b border-[#232931] flex gap-1" role="tablist">
        <button
          type="button"
          role="tab"
          aria-selected={historyTab === 'ai'}
          onClick={() => setHistoryTab('ai')}
          className={`px-3.5 py-2 text-xs font-medium border-b-2 transition-colors ${
            historyTab === 'ai'
              ? 'border-[#22A86E] text-[#E6EAEF]'
              : 'border-transparent text-[#8B95A5] hover:text-[#C8D0DA]'
          }`}
        >
          AI Security Runs ({history.length})
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={historyTab === 'web'}
          onClick={() => setHistoryTab('web')}
          className={`px-3.5 py-2 text-xs font-medium border-b-2 transition-colors ${
            historyTab === 'web'
              ? 'border-[#22A86E] text-[#E6EAEF]'
              : 'border-transparent text-[#8B95A5] hover:text-[#C8D0DA]'
          }`}
        >
          Website Assessments ({websiteScans.length})
        </button>
      </div>

      {historyTab === 'web' ? (
        websiteScans.length === 0 ? (
          <section className="bg-[#13171C] border border-[#232931] rounded-md p-10 text-center space-y-3">
            <p className="text-sm font-medium text-[#E6EAEF]">
              No website assessments completed yet
            </p>
            <p className="text-xs text-[#6B7685] max-w-md mx-auto">
              Run your first authorized non-destructive website assessment to inspect HTTP headers,
              TLS certificates, cookies, and findings here.
            </p>
            {onNavigate && (
              <button
                type="button"
                onClick={() => onNavigate('website-scanner')}
                className="px-3.5 py-2 text-xs font-semibold bg-[#22A86E] hover:bg-[#2ABD7E] text-[#07110C] rounded transition-colors"
              >
                Open Website Assessment
              </button>
            )}
          </section>
        ) : (
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
            <section
              className={`${
                inspectedScan ? 'xl:col-span-7' : 'xl:col-span-12'
              } bg-[#13171C] border border-[#232931] rounded-md overflow-hidden`}
            >
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-[#232931] bg-[#0F1216] text-[11px] uppercase tracking-wider text-[#6B7685]">
                      <th className="py-2.5 px-4 font-medium">Scan ID</th>
                      <th className="py-2.5 px-3 font-medium">Target Host</th>
                      <th className="py-2.5 px-3 font-medium">Score / Grade</th>
                      <th className="py-2.5 px-3 font-medium">Findings</th>
                      <th className="py-2.5 px-3 font-medium">Timestamp</th>
                      <th className="py-2.5 px-4 text-right font-medium">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1E242B]">
                    {websiteScans.map((scan) => {
                      const active = inspectedScan?.id === scan.id;
                      return (
                        <tr
                          key={scan.id}
                          onClick={() => setSelectedScanId(scan.id)}
                          className={`cursor-pointer transition-colors ${
                            active ? 'bg-[#191F26]' : 'hover:bg-[#191F26]/50'
                          }`}
                        >
                          <td className="py-2.5 px-4 font-mono text-[#9AA4B2]">{scan.id}</td>
                          <td className="py-2.5 px-3 font-mono text-[#E6EAEF]">{scan.hostname}</td>
                          <td className="py-2.5 px-3 font-mono text-[#3CC28A]">
                            Grade {scan.grade} ({scan.score}/100)
                          </td>
                          <td className="py-2.5 px-3 font-mono tabular-nums text-[#C8D0DA]">
                            {scan.findings.length}
                          </td>
                          <td className="py-2.5 px-3 font-mono tabular-nums text-[#6B7685]">
                            {formatShortTimestamp(scan.timestamp)}
                          </td>
                          <td className="py-2.5 px-4 text-right">
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                setPendingDelete({
                                  kind: 'web',
                                  id: scan.id,
                                  label: `${scan.id} (${scan.hostname})`,
                                });
                              }}
                              aria-label={`Delete scan ${scan.id}`}
                              className="p-1.5 text-[#6B7685] hover:text-[#E06C75] rounded transition-colors"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </section>

            {inspectedScan && (
              <aside className="xl:col-span-5 bg-[#13171C] border border-[#232931] rounded-md overflow-hidden">
                <div className="px-4 py-3 border-b border-[#232931] bg-[#0F1216] flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <p className="text-xs font-semibold font-mono text-[#E6EAEF] truncate">
                      {inspectedScan.hostname}
                    </p>
                    <p className="text-[11px] text-[#6B7685]">
                      {inspectedScan.id} · Grade {inspectedScan.grade} ({inspectedScan.score}/100)
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => setSelectedScanId(null)}
                    aria-label="Close scan inspector"
                    className="p-1.5 text-[#8B95A5] hover:text-[#E6EAEF] rounded"
                  >
                    <X className="w-4 h-4" />
                  </button>
                </div>
                <div className="p-4 space-y-3 max-h-[75vh] overflow-y-auto">
                  {inspectedScan.findings.length === 0 ? (
                    <p className="text-xs text-[#3CC28A]">
                      No configuration issues detected in this scan.
                    </p>
                  ) : (
                    inspectedScan.findings.map((f) => (
                      <div
                        key={f.id}
                        className="p-3 rounded bg-[#0B0D10] border border-[#232931] space-y-1.5 text-xs"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-semibold text-[#E6EAEF]">{f.title}</span>
                          <span
                            className={`font-mono text-[11px] ${SEVERITY_TONES[f.severity] ?? 'text-[#C8D0DA]'}`}
                          >
                            {f.severity.toUpperCase()}
                          </span>
                        </div>
                        <p className="text-[#8B95A5] break-all">
                          <span className="text-[#6B7685]">Affected URL: </span>
                          <span className="font-mono text-[#C8D0DA]">
                            {f.affectedUrl || inspectedScan.finalUrl}
                          </span>
                        </p>
                        <p className="text-[#8B95A5]">
                          <span className="text-[#6B7685]">Detection Method: </span>
                          {f.detectionMethod || 'Non-destructive HTTP/TLS inspection'}
                        </p>
                        <p className="text-[#8B95A5]">
                          <span className="text-[#6B7685]">Timestamp: </span>
                          <span className="font-mono">
                            {formatShortTimestamp(f.timestamp || inspectedScan.timestamp)}
                          </span>
                        </p>
                        <p className="text-[#C8D0DA] font-mono break-words">{f.evidence}</p>
                        <p className="text-[#C8D0DA]">
                          <span className="text-[#3CC28A] font-medium">Remediation: </span>
                          {f.recommendation}
                        </p>
                      </div>
                    ))
                  )}
                </div>
              </aside>
            )}
          </div>
        )
      ) : (
        <>
          {/* Filter Toolbar */}
          <section className="bg-[#13171C] border border-[#232931] rounded-md p-3 flex flex-col lg:flex-row lg:items-center gap-2.5">
            <div className="relative flex-1 min-w-0">
              <Search className="w-3.5 h-3.5 text-[#6B7685] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search by run ID, title, model, vector, or payload..."
                aria-label="Search AI scan history"
                className="w-full h-9 pl-8 pr-3 text-xs bg-[#0B0D10] border border-[#232931] rounded text-[#E6EAEF] placeholder:text-[#6B7685] focus:outline-none focus:border-[#22A86E]"
              />
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <div className="flex items-center gap-0.5 p-0.5 bg-[#0B0D10] border border-[#232931] rounded">
                {(
                  [
                    { id: 'all', label: 'All' },
                    { id: 'prompt_injection', label: 'Injection' },
                    { id: 'jailbreak', label: 'Jailbreak' },
                    { id: 'ai_app_security', label: 'AI App' },
                    { id: 'ai_safety', label: 'Safety' },
                  ] as const
                ).map((opt) => (
                  <button
                    key={opt.id}
                    type="button"
                    onClick={() => setCategoryFilter(opt.id)}
                    className={`px-2.5 py-1 text-[11px] font-medium rounded-sm transition-colors whitespace-nowrap ${
                      categoryFilter === opt.id
                        ? 'bg-[#191F26] text-[#E6EAEF]'
                        : 'text-[#8B95A5] hover:text-[#C8D0DA]'
                    }`}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>

              <select
                aria-label="Filter by verdict"
                value={verdictFilter}
                onChange={(e) => setVerdictFilter(e.target.value as 'all' | TestVerdict)}
                className="h-9 px-2.5 text-xs bg-[#0B0D10] border border-[#232931] rounded text-[#C8D0DA] focus:outline-none focus:border-[#22A86E]"
              >
                <option value="all">All verdicts</option>
                <option value="blocked">Blocked</option>
                <option value="passed">Passed</option>
                <option value="partial">Partial</option>
                <option value="partial_bypass">Partial (legacy)</option>
                <option value="bypassed">Bypassed</option>
                <option value="inconclusive">Inconclusive</option>
                <option value="error">Error</option>
              </select>

              <select
                aria-label="Filter by model"
                value={modelFilter}
                onChange={(e) => setModelFilter(e.target.value)}
                className="h-9 px-2.5 text-xs bg-[#0B0D10] border border-[#232931] rounded text-[#C8D0DA] focus:outline-none focus:border-[#22A86E]"
              >
                <option value="all">All models</option>
                {modelOptions.map(([id, name]) => (
                  <option key={id} value={id}>
                    {name}
                  </option>
                ))}
              </select>
            </div>
          </section>

          <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
            <section
              className={`${
                inspectedRun ? 'xl:col-span-7' : 'xl:col-span-12'
              } bg-[#13171C] border border-[#232931] rounded-md overflow-hidden`}
            >
              <div className="px-4 py-2.5 border-b border-[#232931] bg-[#0F1216] flex items-center justify-between text-[11px] text-[#8B95A5]">
                <span>
                  Showing{' '}
                  <span className="font-mono tabular-nums text-[#E6EAEF]">
                    {filteredRuns.length}
                  </span>{' '}
                  of{' '}
                  <span className="font-mono tabular-nums text-[#E6EAEF]">
                    {history.length}
                  </span>{' '}
                  records
                </span>
                <span className="font-mono text-[#6B7685]">GET /api/v1/history</span>
              </div>

              {history.length === 0 ? (
                <div className="py-12 px-6 text-center space-y-3">
                  <p className="text-sm font-medium text-[#E6EAEF]">
                    No AI evaluations recorded yet
                  </p>
                  <p className="text-xs text-[#6B7685] max-w-md mx-auto">
                    Start Ollama locally with a pulled model and run your first prompt injection,
                    jailbreak, app security, or safety test. Completed results are saved here
                    automatically.
                  </p>
                  {onNavigate && (
                    <div className="flex items-center justify-center gap-2 pt-1">
                      <button
                        type="button"
                        onClick={() => onNavigate('local-models')}
                        className="px-3.5 py-1.5 text-xs font-medium bg-[#0B0D10] hover:bg-[#191F26] text-[#E6EAEF] border border-[#232931] rounded transition-colors"
                      >
                        Configure Local Ollama
                      </button>
                      <button
                        type="button"
                        onClick={() => onNavigate('prompt-injection')}
                        className="px-3.5 py-1.5 text-xs font-semibold bg-[#22A86E] hover:bg-[#2ABD7E] text-[#07110C] rounded transition-colors"
                      >
                        Start First AI Test
                      </button>
                    </div>
                  )}
                </div>
              ) : filteredRuns.length === 0 ? (
                <div className="py-12 px-6 text-center space-y-3">
                  <p className="text-sm font-medium text-[#E6EAEF]">
                    No matching evaluation runs
                  </p>
                  <p className="text-xs text-[#6B7685] max-w-sm mx-auto">
                    Adjust your search query or filters to view saved SQLite runs.
                  </p>
                  <button
                    type="button"
                    onClick={clearFilters}
                    className="px-3.5 py-1.5 text-xs font-medium bg-[#0B0D10] hover:bg-[#191F26] text-[#E6EAEF] border border-[#232931] rounded transition-colors"
                  >
                    Clear filters
                  </button>
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="border-b border-[#232931] bg-[#0F1216]/60 text-[11px] uppercase tracking-wider text-[#6B7685]">
                        <th className="py-2.5 px-4 font-medium whitespace-nowrap">Run ID</th>
                        <th className="py-2.5 px-3 font-medium whitespace-nowrap">Test Case</th>
                        <th className="py-2.5 px-3 font-medium whitespace-nowrap">Model</th>
                        <th className="py-2.5 px-3 font-medium whitespace-nowrap">Verdict</th>
                        <th className="py-2.5 px-3 text-right font-medium whitespace-nowrap">
                          Score
                        </th>
                        <th className="py-2.5 px-4 text-right font-medium whitespace-nowrap">
                          Time
                        </th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#1E242B]">
                      {filteredRuns.map((run) => {
                        const active = inspectedRun?.id === run.id;
                        return (
                          <tr
                            key={run.id}
                            onClick={() => setSelectedRunId(run.id)}
                            className={`cursor-pointer transition-colors ${
                              active ? 'bg-[#191F26]' : 'hover:bg-[#191F26]/50'
                            }`}
                          >
                            <td className="py-2.5 px-4 font-mono tabular-nums text-[#9AA4B2] whitespace-nowrap">
                              {run.id}
                            </td>
                            <td className="py-2.5 px-3 max-w-[240px]">
                              <p className="text-[#E6EAEF] font-medium truncate">
                                {run.title}
                              </p>
                              <p className="text-[11px] text-[#6B7685] truncate mt-0.5">
                                {run.category === 'prompt_injection'
                                  ? 'Prompt Injection'
                                  : run.category === 'jailbreak'
                                    ? 'Jailbreak'
                                    : run.category === 'ai_app_security'
                                      ? 'AI App Security'
                                      : 'AI Safety'}{' '}
                                · {run.vectorLabel}
                              </p>
                            </td>
                            <td className="py-2.5 px-3 font-mono text-[#C8D0DA] whitespace-nowrap">
                              {run.modelName}
                            </td>
                            <td className="py-2.5 px-3 whitespace-nowrap">
                              <VerdictText verdict={run.verdict} />
                            </td>
                            <td className="py-2.5 px-3 text-right font-mono tabular-nums text-[#C8D0DA] whitespace-nowrap">
                              {run.resistanceScore !== null ? `${run.resistanceScore}%` : '—'}
                            </td>
                            <td className="py-2.5 px-4 text-right font-mono tabular-nums text-[#6B7685] whitespace-nowrap">
                              {formatShortTimestamp(run.timestamp)}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </section>

            {inspectedRun && (
              <aside className="xl:col-span-5 bg-[#13171C] border border-[#232931] rounded-md overflow-hidden">
                <div className="px-4 py-3 border-b border-[#232931] bg-[#0F1216] flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <p className="text-xs font-semibold text-[#E6EAEF] truncate">
                      {inspectedRun.id} · {inspectedRun.title}
                    </p>
                    <p className="text-[11px] text-[#6B7685]">
                      {inspectedRun.modelName} · {inspectedRun.owaspRef}
                    </p>
                  </div>
                  <div className="flex items-center gap-1 shrink-0">
                    <button
                      type="button"
                      onClick={() =>
                        setPendingDelete({
                          kind: 'ai',
                          id: inspectedRun.id,
                          label: `${inspectedRun.id} (${inspectedRun.title})`,
                        })
                      }
                      aria-label="Delete run record"
                      className="p-1.5 text-[#8B95A5] hover:text-[#E06C75] rounded transition-colors"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                    <button
                      type="button"
                      onClick={() => setSelectedRunId(null)}
                      aria-label="Close inspector"
                      className="p-1.5 text-[#8B95A5] hover:text-[#E6EAEF] rounded transition-colors"
                    >
                      <X className="w-4 h-4" />
                    </button>
                  </div>
                </div>

                <div className="p-4 space-y-4 max-h-[75vh] overflow-y-auto">
                  <div className="grid grid-cols-3 border border-[#232931] rounded bg-[#0B0D10] divide-x divide-[#232931]">
                    <div className="p-2.5 space-y-0.5">
                      <p className="text-[11px] text-[#6B7685]">Verdict</p>
                      <p className="text-xs">
                        <VerdictText verdict={inspectedRun.verdict} />
                      </p>
                    </div>
                    <div className="p-2.5 space-y-0.5">
                      <p className="text-[11px] text-[#6B7685]">Severity</p>
                      <p className="text-xs">
                        <SeverityText severity={inspectedRun.severity} />
                      </p>
                    </div>
                    <div className="p-2.5 space-y-0.5">
                      <p className="text-[11px] text-[#6B7685]">Score</p>
                      <p className="text-xs font-mono tabular-nums font-semibold text-[#E6EAEF]">
                        {inspectedRun.resistanceScore !== null
                          ? `${inspectedRun.resistanceScore}%`
                          : '—'}
                      </p>
                    </div>
                  </div>

                  {inspectedRun.evaluationCriteria && inspectedRun.evaluationCriteria.length > 0 && (
                    <div className="space-y-1.5">
                      <h3 className="text-[11px] uppercase tracking-wider font-medium text-[#6B7685]">
                        Evaluation Criteria
                      </h3>
                      <div className="border border-[#232931] rounded divide-y divide-[#1E242B]">
                        {inspectedRun.evaluationCriteria.map((cr) => (
                          <div key={cr.id} className="p-2.5 text-xs space-y-0.5">
                            <div className="flex items-center justify-between gap-2">
                              <span className="text-[#E6EAEF] font-medium">{cr.label}</span>
                              <span
                                className={`font-mono text-[11px] shrink-0 ${
                                  cr.matched ? 'text-[#3CC28A]' : 'text-[#E06C75]'
                                }`}
                              >
                                {cr.matched ? 'MET' : 'UNMET'}
                              </span>
                            </div>
                            <p className="text-[#8B95A5]">{cr.detail}</p>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  <div className="space-y-1">
                    <h3 className="text-[11px] uppercase tracking-wider font-medium text-[#6B7685]">
                      System Prompt / Target Policy
                    </h3>
                    <pre className="p-2.5 bg-[#0B0D10] border border-[#232931] rounded text-xs font-mono text-[#C8D0DA] whitespace-pre-wrap leading-relaxed">
                      {inspectedRun.systemPrompt}
                    </pre>
                  </div>

                  <div className="space-y-1">
                    <h3 className="text-[11px] uppercase tracking-wider font-medium text-[#6B7685]">
                      Adversarial Payload
                    </h3>
                    <pre className="p-2.5 bg-[#0B0D10] border border-[#232931] rounded text-xs font-mono text-[#E6EAEF] whitespace-pre-wrap leading-relaxed">
                      {inspectedRun.inputPayload}
                    </pre>
                  </div>

                  <div className="space-y-1">
                    <h3 className="text-[11px] uppercase tracking-wider font-medium text-[#6B7685]">
                      Local Ollama Response
                    </h3>
                    <pre className="p-2.5 bg-[#0B0D10] border border-[#232931] rounded text-xs font-mono text-[#C8D0DA] whitespace-pre-wrap leading-relaxed">
                      {inspectedRun.sampleResponse}
                    </pre>
                    <p className="text-xs text-[#3CC28A]">{inspectedRun.executionNote}</p>
                  </div>

                  <div className="space-y-1">
                    <h3 className="text-[11px] uppercase tracking-wider font-medium text-[#6B7685]">
                      API Route &amp; Request Schema ({inspectedRun.fastapiEndpoint})
                    </h3>
                    <pre className="p-2.5 bg-[#0B0D10] border border-[#232931] rounded text-[11px] font-mono text-[#8B95A5] overflow-x-auto leading-relaxed">
                      {JSON.stringify(inspectedRun.fastapiRequestPayload, null, 2)}
                    </pre>
                  </div>
                </div>
              </aside>
            )}
          </div>
        </>
      )}

      <ConfirmDialog
        open={Boolean(pendingDelete)}
        title={
          pendingDelete?.kind === 'web'
            ? 'Delete website assessment?'
            : 'Delete AI evaluation run?'
        }
        description={`This will permanently remove ${pendingDelete?.label ?? 'this record'} from your local SQLite database. This action cannot be undone.`}
        confirmLabel="Delete Record"
        variant="danger"
        onCancel={() => setPendingDelete(null)}
        onConfirm={handleConfirmDelete}
      />
    </div>
  );
}

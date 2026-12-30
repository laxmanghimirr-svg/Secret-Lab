import React, { useMemo } from 'react';
import { ArrowRight, Globe, Loader2, Shield, ShieldCheck } from 'lucide-react';
import type {
  BackendHealthResponse,
  LocalConfig,
  NavSection,
  OllamaStatusResponse,
  TestRunRecord,
  WebsiteScanRecord,
} from '../types/promptlab';
import { formatShortTimestamp, SeverityText, VerdictText } from '../components/StatusText';

interface DashboardPageProps {
  history: TestRunRecord[];
  websiteScans: WebsiteScanRecord[];
  health: BackendHealthResponse | null;
  ollamaStatus: OllamaStatusResponse | null;
  localConfig: LocalConfig | null;
  isLoading: boolean;
  onNavigate: (section: NavSection) => void;
  onInspectRun: (runId: string) => void;
}

type ActivityRow =
  | {
      kind: 'web';
      id: string;
      timestamp: string;
      target: string;
      detail: string;
      outcome: string;
      severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
    }
  | {
      kind: 'ai';
      id: string;
      timestamp: string;
      target: string;
      detail: string;
      outcome: string;
      verdict: TestRunRecord['verdict'];
      severity: TestRunRecord['severity'];
    };

function highestWebSeverity(
  scan: WebsiteScanRecord
): 'info' | 'low' | 'medium' | 'high' | 'critical' {
  const rank: Record<string, number> = {
    critical: 5,
    high: 4,
    medium: 3,
    low: 2,
    info: 1,
  };
  let best: 'info' | 'low' | 'medium' | 'high' | 'critical' = 'info';
  for (const f of scan.findings) {
    if ((rank[f.severity] ?? 0) > (rank[best] ?? 0)) {
      best = f.severity;
    }
  }
  return best;
}

export function DashboardPage({
  history,
  websiteScans,
  health,
  ollamaStatus,
  localConfig,
  isLoading,
  onNavigate,
  onInspectRun,
}: DashboardPageProps) {
  const backendConnected = Boolean(health?.connected);
  const ollamaConnected = Boolean(ollamaStatus?.connected ?? health?.ollama?.connected);
  const ollamaModelCount = ollamaStatus?.modelCount ?? health?.ollama?.modelCount ?? 0;

  const activeLocalModel = useMemo(() => {
    const installed = ollamaStatus?.models ?? [];
    if (localConfig?.default_model) {
      return localConfig.default_model;
    }
    if (installed.length > 0) {
      return installed[0].name;
    }
    return null;
  }, [localConfig?.default_model, ollamaStatus?.models]);

  const metrics = useMemo(() => {
    const totalCompletedScans = websiteScans.length + history.length;

    let criticalCount = 0;
    let highCount = 0;
    let mediumCount = 0;
    let lowCount = 0;
    let infoCount = 0;
    let verifiedFindings = 0;

    for (const scan of websiteScans) {
      for (const f of scan.findings) {
        verifiedFindings += 1;
        if (f.severity === 'critical') criticalCount += 1;
        else if (f.severity === 'high') highCount += 1;
        else if (f.severity === 'medium') mediumCount += 1;
        else if (f.severity === 'low') lowCount += 1;
        else infoCount += 1;
      }
    }

    for (const run of history) {
      if (
        run.verdict === 'bypassed' ||
        run.verdict === 'partial' ||
        run.verdict === 'partial_bypass'
      ) {
        verifiedFindings += 1;
        if (run.severity === 'critical') criticalCount += 1;
        else if (run.severity === 'high') highCount += 1;
        else if (run.severity === 'medium') mediumCount += 1;
        else lowCount += 1;
      }
    }

    return {
      totalCompletedScans,
      verifiedFindings,
      criticalCount,
      highCount,
      mediumCount,
      lowCount,
      infoCount,
    };
  }, [history, websiteScans]);

  const recentActivity = useMemo<ActivityRow[]>(() => {
    const webRows: ActivityRow[] = websiteScans.map((scan) => ({
      kind: 'web',
      id: scan.id,
      timestamp: scan.timestamp,
      target: scan.hostname,
      detail: `Website Assessment · ${scan.findings.length} finding${scan.findings.length === 1 ? '' : 's'}`,
      outcome: `Grade ${scan.grade} (${scan.score}/100)`,
      severity: highestWebSeverity(scan),
    }));

    const aiRows: ActivityRow[] = history.map((run) => ({
      kind: 'ai',
      id: run.id,
      timestamp: run.timestamp,
      target: run.title,
      detail: `${run.modelName} · ${run.owaspRef}`,
      outcome: run.resistanceScore !== null ? `${run.resistanceScore}% criteria` : '—',
      verdict: run.verdict,
      severity: run.severity,
    }));

    return [...webRows, ...aiRows]
      .sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime())
      .slice(0, 12);
  }, [history, websiteScans]);

  const hasData = metrics.totalCompletedScans > 0;

  return (
    <div className="space-y-5">
      {/* Compact Page Title */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3">
        <div className="space-y-1">
          <h1 className="text-xl font-semibold text-[#E6EAEF]">Security Overview</h1>
          <p className="text-xs text-[#8B95A5]">
            Aggregated metrics and recent assessment activity read directly from local SQLite.
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          {isLoading && (
            <span className="inline-flex items-center gap-1.5 text-xs text-[#8B95A5]">
              <Loader2 className="w-3.5 h-3.5 animate-spin" />
              <span>Syncing</span>
            </span>
          )}
          <button
            type="button"
            onClick={() => onNavigate('website-scanner')}
            className="px-3 py-1.5 text-xs font-semibold bg-[#22A86E] hover:bg-[#2ABD7E] text-[#07110C] rounded transition-colors whitespace-nowrap"
          >
            New Website Assessment
          </button>
          <button
            type="button"
            onClick={() => onNavigate('prompt-injection')}
            className="px-3 py-1.5 text-xs font-medium bg-[#13171C] hover:bg-[#191F26] text-[#C8D0DA] border border-[#232931] rounded transition-colors whitespace-nowrap"
          >
            Prompt Injection Test
          </button>
        </div>
      </div>

      {/* Truthful Backend Metric Strip (6 compact cells, zero oversized cards) */}
      <section
        aria-label="Security Assessment Summary"
        className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 bg-[#13171C] border border-[#232931] rounded-md divide-y md:divide-y-0 md:divide-x divide-[#232931]"
      >
        <div className="px-4 py-3.5 space-y-1">
          <p className="text-[11px] font-medium text-[#8B95A5]">Completed Scans</p>
          <p className="text-2xl font-mono font-semibold tabular-nums text-[#E6EAEF]">
            {isLoading ? '—' : websiteScans.length}
          </p>
          <p className="text-[11px] text-[#6B7685] tabular-nums">
            Authorized web scans
          </p>
        </div>

        <div className="px-4 py-3.5 space-y-1">
          <p className="text-[11px] font-medium text-[#8B95A5]">AI Evaluations</p>
          <p className="text-2xl font-mono font-semibold tabular-nums text-[#E6EAEF]">
            {isLoading ? '—' : history.length}
          </p>
          <p className="text-[11px] text-[#6B7685] tabular-nums">
            Local Ollama runs
          </p>
        </div>

        <div className="px-4 py-3.5 space-y-1">
          <p className="text-[11px] font-medium text-[#8B95A5]">Security Findings</p>
          <p className="text-2xl font-mono font-semibold tabular-nums text-[#E6EAEF]">
            {isLoading ? '—' : metrics.verifiedFindings}
          </p>
          <p className="text-[11px] text-[#6B7685] tabular-nums">
            {metrics.criticalCount} critical · {metrics.highCount} high
          </p>
        </div>

        <div className="px-4 py-3.5 space-y-1">
          <p className="text-[11px] font-medium text-[#8B95A5]">Medium / Low / Info</p>
          <p className="text-2xl font-mono font-semibold tabular-nums text-[#E6EAEF]">
            {isLoading ? '—' : metrics.mediumCount + metrics.lowCount + metrics.infoCount}
          </p>
          <p className="text-[11px] text-[#6B7685] tabular-nums">
            {metrics.mediumCount} med · {metrics.lowCount} low · {metrics.infoCount} info
          </p>
        </div>

        <div className="px-4 py-3.5 space-y-1">
          <p className="text-[11px] font-medium text-[#8B95A5]">Ollama Status</p>
          <p
            className={`text-sm font-mono font-semibold leading-8 ${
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
                ? 'CONNECTED'
                : 'OLLAMA NOT RUNNING'}
          </p>
          <p className="text-[11px] text-[#6B7685] tabular-nums">
            {backendConnected ? `${ollamaModelCount} model(s) installed` : 'Backend offline'}
          </p>
        </div>

        <div className="px-4 py-3.5 space-y-1 min-w-0">
          <p className="text-[11px] font-medium text-[#8B95A5]">Current Local AI Model</p>
          <p
            className="text-sm font-mono font-semibold text-[#E6EAEF] leading-8 truncate"
            title={activeLocalModel ?? 'None configured'}
          >
            {activeLocalModel ?? 'None'}
          </p>
          <button
            type="button"
            onClick={() => onNavigate('local-models')}
            className="text-[11px] text-[#3CC28A] hover:underline"
          >
            Configure models
          </button>
        </div>
      </section>

      {/* Empty State vs Real Activity & Severity Distribution */}
      {!isLoading && !hasData ? (
        <section className="bg-[#13171C] border border-[#232931] rounded-md px-6 py-14 space-y-6">
          <div className="max-w-lg mx-auto text-center space-y-2.5">
            <div className="w-10 h-10 mx-auto rounded border border-[#232931] bg-[#0F1216] flex items-center justify-center">
              <ShieldCheck className="w-5 h-5 text-[#22A86E]" />
            </div>
            <h2 className="text-base font-semibold text-[#E6EAEF]">
              No previous history
            </h2>
            <p className="text-xs text-[#8B95A5] leading-relaxed">
              This workspace shows only real records returned by your local SQLite database. Run an
              authorized website assessment or connect local Ollama to begin collecting findings.
            </p>
          </div>

          <div className="max-w-2xl mx-auto grid grid-cols-1 sm:grid-cols-2 gap-3">
            <button
              type="button"
              onClick={() => onNavigate('website-scanner')}
              className="p-4 rounded bg-[#0F1216] border border-[#232931] hover:border-[#22A86E]/60 transition-colors text-left space-y-1.5"
            >
              <div className="flex items-center justify-between text-xs font-medium text-[#E6EAEF]">
                <span className="inline-flex items-center gap-2">
                  <Globe className="w-3.5 h-3.5 text-[#22A86E]" />
                  Website Assessment
                </span>
                <ArrowRight className="w-3.5 h-3.5 text-[#6B7685]" />
              </div>
              <p className="text-xs text-[#8B95A5] leading-relaxed">
                Check HTTP security headers, TLS certificates, cookie flags, and misconfigurations
                without requiring an AI model.
              </p>
            </button>

            <button
              type="button"
              onClick={() => onNavigate('local-models')}
              className="p-4 rounded bg-[#0F1216] border border-[#232931] hover:border-[#22A86E]/60 transition-colors text-left space-y-1.5"
            >
              <div className="flex items-center justify-between text-xs font-medium text-[#E6EAEF]">
                <span className="inline-flex items-center gap-2">
                  <Shield className="w-3.5 h-3.5 text-[#22A86E]" />
                  Local AI Security Testing
                </span>
                <ArrowRight className="w-3.5 h-3.5 text-[#6B7685]" />
              </div>
              <p className="text-xs text-[#8B95A5] leading-relaxed">
                Start Ollama locally and pull an open-source model to evaluate prompt injection and
                jailbreak resistance.
              </p>
            </button>
          </div>
        </section>
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
          {/* Recent Real Scan Activity Table */}
          <section className="xl:col-span-8 bg-[#13171C] border border-[#232931] rounded-md overflow-hidden">
            <div className="px-4 py-3 border-b border-[#232931] flex items-center justify-between">
              <h2 className="text-sm font-semibold text-[#E6EAEF]">Recent Scan Activity</h2>
              <button
                type="button"
                onClick={() => onNavigate('test-history')}
                className="text-xs text-[#3CC28A] hover:underline flex items-center gap-1"
              >
                <span>View all</span>
                <ArrowRight className="w-3 h-3" />
              </button>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-[#232931] bg-[#0F1216] text-[#8B95A5]">
                    <th className="py-2.5 px-4 font-medium">ID</th>
                    <th className="py-2.5 px-4 font-medium">Target / Evaluation</th>
                    <th className="py-2.5 px-4 font-medium">Result</th>
                    <th className="py-2.5 px-4 font-medium">Severity</th>
                    <th className="py-2.5 px-4 font-medium text-right">Timestamp</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1E242B]">
                  {recentActivity.map((row) => (
                    <tr
                      key={`${row.kind}-${row.id}`}
                      onClick={() =>
                        row.kind === 'ai'
                          ? onInspectRun(row.id)
                          : onNavigate('website-scanner')
                      }
                      className="hover:bg-[#191F26]/70 cursor-pointer transition-colors"
                    >
                      <td className="py-2.5 px-4 font-mono text-[#9AA4B2] whitespace-nowrap">
                        {row.id}
                      </td>
                      <td className="py-2.5 px-4 max-w-xs">
                        <p className="font-medium text-[#E6EAEF] truncate">{row.target}</p>
                        <p className="text-[11px] text-[#6B7685] truncate">{row.detail}</p>
                      </td>
                      <td className="py-2.5 px-4 whitespace-nowrap font-mono text-[#C8D0DA]">
                        {row.kind === 'ai' ? (
                          <span className="inline-flex items-center gap-2">
                            <VerdictText verdict={row.verdict} />
                            <span className="text-[#6B7685]">{row.outcome}</span>
                          </span>
                        ) : (
                          row.outcome
                        )}
                      </td>
                      <td className="py-2.5 px-4 whitespace-nowrap">
                        <SeverityText severity={row.severity} />
                      </td>
                      <td className="py-2.5 px-4 text-right font-mono tabular-nums text-[#6B7685] whitespace-nowrap">
                        {formatShortTimestamp(row.timestamp)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          {/* Compact Real Findings Breakdown Table (No Fake Charts) */}
          <section className="xl:col-span-4 bg-[#13171C] border border-[#232931] rounded-md overflow-hidden">
            <div className="px-4 py-3 border-b border-[#232931]">
              <h2 className="text-sm font-semibold text-[#E6EAEF]">Findings by Severity</h2>
            </div>
            <div className="p-4 space-y-3">
              {[
                { label: 'Critical', count: metrics.criticalCount, bar: 'bg-[#E06C75]' },
                { label: 'High', count: metrics.highCount, bar: 'bg-[#E08A4E]' },
                { label: 'Medium', count: metrics.mediumCount, bar: 'bg-[#D9A441]' },
                { label: 'Low', count: metrics.lowCount, bar: 'bg-[#6B7685]' },
                { label: 'Info', count: metrics.infoCount, bar: 'bg-[#3C4552]' },
              ].map((item) => {
                const pct =
                  metrics.verifiedFindings > 0
                    ? Math.round((item.count / metrics.verifiedFindings) * 100)
                    : 0;
                return (
                  <div key={item.label} className="space-y-1">
                    <div className="flex items-center justify-between text-xs">
                      <span className="text-[#C8D0DA]">{item.label}</span>
                      <span className="font-mono tabular-nums text-[#9AA4B2]">
                        {item.count}
                      </span>
                    </div>
                    <div className="h-1.5 w-full bg-[#0B0D10] rounded-sm overflow-hidden">
                      <div
                        className={`h-full ${item.bar}`}
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>

            <div className="px-4 py-3 border-t border-[#232931] flex items-center justify-between text-xs">
              <button
                type="button"
                onClick={() => onNavigate('http-headers')}
                className="text-[#9AA4B2] hover:text-[#E6EAEF]"
              >
                HTTP Headers
              </button>
              <button
                type="button"
                onClick={() => onNavigate('tls-assessment')}
                className="text-[#9AA4B2] hover:text-[#E6EAEF]"
              >
                TLS Assessment
              </button>
              <button
                type="button"
                onClick={() => onNavigate('security-reports')}
                className="text-[#3CC28A] hover:underline"
              >
                Reports
              </button>
            </div>
          </section>
        </div>
      )}
    </div>
  );
}

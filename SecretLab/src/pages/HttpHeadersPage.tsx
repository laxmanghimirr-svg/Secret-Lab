import React, { useMemo, useState } from 'react';
import { ArrowRight, Download, Search, SlidersHorizontal } from 'lucide-react';
import type { NavSection, WebsiteScanRecord } from '../types/promptlab';
import { csvCell, downloadTextFile, formatShortTimestamp, SeverityText } from '../components/StatusText';

interface HttpHeadersPageProps {
  scans: WebsiteScanRecord[];
  onNavigate: (section: NavSection) => void;
}

type StatusFilter = 'all' | 'pass' | 'warn' | 'missing';

export function HttpHeadersPage({ scans, onNavigate }: HttpHeadersPageProps) {
  const [selectedScanId, setSelectedScanId] = useState<string>(scans[0]?.id ?? '');
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all');
  const [query, setQuery] = useState('');

  const activeScan = scans.find((s) => s.id === selectedScanId) ?? scans[0] ?? null;

  const headerCounts = useMemo(() => {
    if (!activeScan) return { total: 0, pass: 0, warn: 0, missing: 0 };
    return activeScan.headers.reduce(
      (acc, h) => {
        acc.total += 1;
        acc[h.status] += 1;
        return acc;
      },
      { total: 0, pass: 0, warn: 0, missing: 0 }
    );
  }, [activeScan]);

  const filteredHeaders = useMemo(() => {
    if (!activeScan) return [];
    const q = query.trim().toLowerCase();
    return activeScan.headers.filter((h) => {
      if (statusFilter !== 'all' && h.status !== statusFilter) return false;
      if (q) {
        const hay = `${h.name} ${h.value} ${h.recommendation}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [activeScan, statusFilter, query]);

  const headerFindings = useMemo(() => {
    if (!activeScan) return [];
    return activeScan.findings.filter((f) => f.category === 'security_headers');
  }, [activeScan]);

  const handleExportCsv = () => {
    if (!activeScan) return;
    const rows = [
      ['Header', 'Status', 'Observed Value', 'Recommendation'].join(','),
      ...activeScan.headers.map((h) =>
        [
          csvCell(h.name),
          csvCell(h.status.toUpperCase()),
          csvCell(h.value || ''),
          csvCell(h.recommendation || ''),
        ].join(',')
      ),
    ];
    downloadTextFile(
      `promptlab-headers-${activeScan.hostname}.csv`,
      rows.join('\n'),
      'text/csv;charset=utf-8;'
    );
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3">
        <div className="space-y-1">
          <h1 className="text-xl font-semibold text-[#E6EAEF]">HTTP Security Headers</h1>
          <p className="text-xs text-[#8B95A5]">
            Response header posture extracted strictly from completed authorized website assessments
            in local SQLite.
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          {activeScan && (
            <button
              type="button"
              onClick={handleExportCsv}
              className="px-3 py-1.5 text-xs font-medium bg-[#13171C] hover:bg-[#191F26] text-[#C8D0DA] border border-[#232931] rounded transition-colors flex items-center gap-1.5 whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5 text-[#8B95A5]" />
              <span>Export CSV</span>
            </button>
          )}
          <button
            type="button"
            onClick={() => onNavigate('website-scanner')}
            className="px-3 py-1.5 text-xs font-semibold bg-[#22A86E] hover:bg-[#2ABD7E] text-[#07110C] rounded transition-colors whitespace-nowrap"
          >
            Run Website Assessment
          </button>
        </div>
      </div>

      {!activeScan ? (
        <section className="bg-[#13171C] border border-[#232931] rounded-md px-6 py-14 text-center space-y-3">
          <div className="w-9 h-9 mx-auto rounded border border-[#232931] bg-[#0F1216] flex items-center justify-center">
            <SlidersHorizontal className="w-4 h-4 text-[#22A86E]" />
          </div>
          <div className="space-y-1 max-w-md mx-auto">
            <h2 className="text-sm font-semibold text-[#E6EAEF]">
              No HTTP header assessments available
            </h2>
            <p className="text-xs text-[#8B95A5] leading-relaxed">
              Run an authorized Website Assessment to inspect headers such as
              Content-Security-Policy, Strict-Transport-Security, X-Frame-Options, and
              Referrer-Policy.
            </p>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('website-scanner')}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold bg-[#22A86E] hover:bg-[#2ABD7E] text-[#07110C] rounded transition-colors"
          >
            <span>Start Website Assessment</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </section>
      ) : (
        <>
          {/* Assessment Selector + Summary Strip */}
          <section className="bg-[#13171C] border border-[#232931] rounded-md overflow-hidden">
            <div className="px-4 py-3 border-b border-[#232931] flex flex-col md:flex-row md:items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <label htmlFor="header-scan-select" className="text-[#8B95A5]">
                  Assessment
                </label>
                <select
                  id="header-scan-select"
                  value={activeScan.id}
                  onChange={(e) => setSelectedScanId(e.target.value)}
                  className="h-8 px-2.5 text-xs font-mono bg-[#0B0D10] border border-[#232931] rounded text-[#E6EAEF] focus:outline-none focus:border-[#22A86E]"
                >
                  {scans.map((scan) => (
                    <option key={scan.id} value={scan.id}>
                      {scan.hostname} · {scan.id} · {formatShortTimestamp(scan.timestamp)}
                    </option>
                  ))}
                </select>
              </div>
              <div className="text-xs text-[#8B95A5] font-mono">
                {activeScan.finalUrl} · HTTP {activeScan.statusCode}
              </div>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-[#232931]">
              <div className="px-4 py-3">
                <p className="text-[11px] text-[#8B95A5]">Headers Checked</p>
                <p className="text-lg font-mono font-semibold tabular-nums text-[#E6EAEF] mt-0.5">
                  {headerCounts.total}
                </p>
              </div>
              <div className="px-4 py-3">
                <p className="text-[11px] text-[#8B95A5]">Passing</p>
                <p className="text-lg font-mono font-semibold tabular-nums text-[#3CC28A] mt-0.5">
                  {headerCounts.pass}
                </p>
              </div>
              <div className="px-4 py-3">
                <p className="text-[11px] text-[#8B95A5]">Needs Hardening</p>
                <p className="text-lg font-mono font-semibold tabular-nums text-[#D9A441] mt-0.5">
                  {headerCounts.warn}
                </p>
              </div>
              <div className="px-4 py-3">
                <p className="text-[11px] text-[#8B95A5]">Missing</p>
                <p className="text-lg font-mono font-semibold tabular-nums text-[#E06C75] mt-0.5">
                  {headerCounts.missing}
                </p>
              </div>
            </div>
          </section>

          {/* Filter & Table */}
          <section className="bg-[#13171C] border border-[#232931] rounded-md overflow-hidden">
            <div className="px-4 py-3 border-b border-[#232931] flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div className="relative flex-1 max-w-sm">
                <Search className="w-3.5 h-3.5 text-[#6B7685] absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  type="text"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Filter header name or value..."
                  className="w-full h-8 pl-8 pr-3 text-xs bg-[#0B0D10] border border-[#232931] rounded text-[#E6EAEF] placeholder:text-[#5B6472] focus:outline-none focus:border-[#22A86E]"
                />
              </div>

              <div className="flex items-center gap-1 p-0.5 bg-[#0B0D10] border border-[#232931] rounded">
                {(
                  [
                    ['all', `All (${headerCounts.total})`],
                    ['pass', `Pass (${headerCounts.pass})`],
                    ['warn', `Warn (${headerCounts.warn})`],
                    ['missing', `Missing (${headerCounts.missing})`],
                  ] as const
                ).map(([id, label]) => (
                  <button
                    key={id}
                    type="button"
                    onClick={() => setStatusFilter(id)}
                    className={`px-2.5 py-1 text-[11px] font-medium rounded transition-colors whitespace-nowrap ${
                      statusFilter === id
                        ? 'bg-[#191F26] text-[#E6EAEF]'
                        : 'text-[#8B95A5] hover:text-[#E6EAEF]'
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-[#232931] bg-[#0F1216] text-[#8B95A5]">
                    <th className="py-2.5 px-4 font-medium">Header</th>
                    <th className="py-2.5 px-4 font-medium">Status</th>
                    <th className="py-2.5 px-4 font-medium">Observed Value</th>
                    <th className="py-2.5 px-4 font-medium">Recommendation</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1E242B]">
                  {filteredHeaders.length === 0 ? (
                    <tr>
                      <td colSpan={4} className="py-8 px-4 text-center text-[#6B7685]">
                        No headers match the current filter.
                      </td>
                    </tr>
                  ) : (
                    filteredHeaders.map((h) => (
                      <tr key={h.name} className="hover:bg-[#191F26]/60">
                        <td className="py-2.5 px-4 font-mono text-[#E6EAEF] whitespace-nowrap">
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
                            {h.status === 'pass'
                              ? 'Pass'
                              : h.status === 'warn'
                                ? 'Warn'
                                : 'Missing'}
                          </span>
                        </td>
                        <td className="py-2.5 px-4 font-mono text-[#9AA4B2] max-w-xs truncate">
                          {h.value || '—'}
                        </td>
                        <td className="py-2.5 px-4 text-[#C8D0DA] leading-relaxed">
                          {h.recommendation}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </section>

          {/* Header Findings Table */}
          {headerFindings.length > 0 && (
            <section className="bg-[#13171C] border border-[#232931] rounded-md overflow-hidden">
              <div className="px-4 py-3 border-b border-[#232931]">
                <h2 className="text-sm font-semibold text-[#E6EAEF]">
                  Header Findings ({headerFindings.length})
                </h2>
              </div>
              <div className="divide-y divide-[#1E242B]">
                {headerFindings.map((f) => (
                  <div key={f.id} className="px-4 py-3 space-y-1.5 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-medium text-[#E6EAEF]">{f.title}</span>
                      <div className="flex items-center gap-3 font-mono">
                        <span className="text-[#6B7685]">{f.owaspRef}</span>
                        <SeverityText severity={f.severity} />
                      </div>
                    </div>
                    <p className="text-[#8B95A5]">
                      <span className="text-[#6B7685]">URL: </span>
                      <span className="font-mono text-[#C8D0DA]">{f.affectedUrl}</span>
                      <span className="mx-2 text-[#3C4552]">·</span>
                      <span className="text-[#6B7685]">Method: </span>
                      <span>{f.detectionMethod}</span>
                    </p>
                    <p className="font-mono text-[#C8D0DA] bg-[#0B0D10] border border-[#232931] rounded px-3 py-1.5">
                      {f.evidence}
                    </p>
                    <p className="text-[#9AA4B2]">
                      <span className="text-[#3CC28A] font-medium">Remediation: </span>
                      {f.recommendation}
                    </p>
                  </div>
                ))}
              </div>
            </section>
          )}
        </>
      )}
    </div>
  );
}

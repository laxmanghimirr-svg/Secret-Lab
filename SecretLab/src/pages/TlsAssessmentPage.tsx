import React, { useMemo, useState } from 'react';
import { ArrowRight, Lock } from 'lucide-react';
import type { NavSection, WebsiteScanRecord } from '../types/promptlab';
import { formatShortTimestamp, SeverityText } from '../components/StatusText';

interface TlsAssessmentPageProps {
  scans: WebsiteScanRecord[];
  onNavigate: (section: NavSection) => void;
}

export function TlsAssessmentPage({ scans, onNavigate }: TlsAssessmentPageProps) {
  const [selectedScanId, setSelectedScanId] = useState<string>(scans[0]?.id ?? '');
  const activeScan = scans.find((s) => s.id === selectedScanId) ?? scans[0] ?? null;

  const tlsFindings = useMemo(() => {
    if (!activeScan) return [];
    return activeScan.findings.filter((f) => f.category === 'tls_https');
  }, [activeScan]);

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3">
        <div className="space-y-1">
          <h1 className="text-xl font-semibold text-[#E6EAEF]">TLS Assessment</h1>
          <p className="text-xs text-[#8B95A5]">
            HTTPS enforcement, protocol version, certificate validity, and chain verification from
            completed authorized website assessments.
          </p>
        </div>

        <button
          type="button"
          onClick={() => onNavigate('website-scanner')}
          className="px-3 py-1.5 text-xs font-semibold bg-[#22A86E] hover:bg-[#2ABD7E] text-[#07110C] rounded transition-colors whitespace-nowrap shrink-0"
        >
          Run Website Assessment
        </button>
      </div>

      {!activeScan ? (
        <section className="bg-[#13171C] border border-[#232931] rounded-md px-6 py-14 text-center space-y-3">
          <div className="w-9 h-9 mx-auto rounded border border-[#232931] bg-[#0F1216] flex items-center justify-center">
            <Lock className="w-4 h-4 text-[#22A86E]" />
          </div>
          <div className="space-y-1 max-w-md mx-auto">
            <h2 className="text-sm font-semibold text-[#E6EAEF]">
              No TLS assessments recorded yet
            </h2>
            <p className="text-xs text-[#8B95A5] leading-relaxed">
              Run an authorized Website Assessment against an HTTPS target you own or have
              permission to test to review certificate metadata and expiry here.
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
          {/* Selector + Key TLS Metrics */}
          <section className="bg-[#13171C] border border-[#232931] rounded-md overflow-hidden">
            <div className="px-4 py-3 border-b border-[#232931] flex flex-col md:flex-row md:items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <label htmlFor="tls-scan-select" className="text-[#8B95A5]">
                  Assessment
                </label>
                <select
                  id="tls-scan-select"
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
              <span className="text-xs font-mono text-[#8B95A5]">{activeScan.finalUrl}</span>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-[#232931]">
              <div className="px-4 py-3">
                <p className="text-[11px] text-[#8B95A5]">HTTPS</p>
                <p
                  className={`text-sm font-mono font-semibold mt-1 ${
                    activeScan.tls.isHttps ? 'text-[#3CC28A]' : 'text-[#E06C75]'
                  }`}
                >
                  {activeScan.tls.isHttps ? 'Enabled' : 'Not Enabled'}
                </p>
              </div>
              <div className="px-4 py-3">
                <p className="text-[11px] text-[#8B95A5]">Negotiated Protocol</p>
                <p className="text-sm font-mono font-semibold text-[#E6EAEF] mt-1">
                  {activeScan.tls.protocol ?? '—'}
                </p>
              </div>
              <div className="px-4 py-3">
                <p className="text-[11px] text-[#8B95A5]">Chain Verification</p>
                <p
                  className={`text-sm font-mono font-semibold mt-1 ${
                    activeScan.tls.authorized
                      ? 'text-[#3CC28A]'
                      : activeScan.tls.error
                        ? 'text-[#E06C75]'
                        : 'text-[#8B95A5]'
                  }`}
                >
                  {activeScan.tls.authorized
                    ? 'Verified'
                    : activeScan.tls.error
                      ? 'Failed'
                      : '—'}
                </p>
              </div>
              <div className="px-4 py-3">
                <p className="text-[11px] text-[#8B95A5]">Days Until Expiry</p>
                <p
                  className={`text-sm font-mono font-semibold tabular-nums mt-1 ${
                    typeof activeScan.tls.daysRemaining !== 'number'
                      ? 'text-[#8B95A5]'
                      : activeScan.tls.daysRemaining < 14
                        ? 'text-[#E06C75]'
                        : activeScan.tls.daysRemaining < 30
                          ? 'text-[#D9A441]'
                          : 'text-[#E6EAEF]'
                  }`}
                >
                  {typeof activeScan.tls.daysRemaining === 'number'
                    ? `${activeScan.tls.daysRemaining} days`
                    : '—'}
                </p>
              </div>
            </div>
          </section>

          {/* Certificate Detail Table */}
          <section className="bg-[#13171C] border border-[#232931] rounded-md overflow-hidden">
            <div className="px-4 py-3 border-b border-[#232931]">
              <h2 className="text-sm font-semibold text-[#E6EAEF]">Certificate Metadata</h2>
            </div>
            <table className="w-full text-left border-collapse text-xs">
              <tbody className="divide-y divide-[#1E242B]">
                <tr>
                  <th className="py-2.5 px-4 font-medium text-[#8B95A5] w-48">Subject (CN)</th>
                  <td className="py-2.5 px-4 font-mono text-[#E6EAEF]">
                    {activeScan.tls.subject ?? '—'}
                  </td>
                </tr>
                <tr>
                  <th className="py-2.5 px-4 font-medium text-[#8B95A5]">Issuer</th>
                  <td className="py-2.5 px-4 text-[#C8D0DA]">
                    {activeScan.tls.issuer ?? '—'}
                  </td>
                </tr>
                <tr>
                  <th className="py-2.5 px-4 font-medium text-[#8B95A5]">Valid From</th>
                  <td className="py-2.5 px-4 font-mono text-[#C8D0DA]">
                    {activeScan.tls.validFrom ?? '—'}
                  </td>
                </tr>
                <tr>
                  <th className="py-2.5 px-4 font-medium text-[#8B95A5]">Valid To</th>
                  <td className="py-2.5 px-4 font-mono text-[#C8D0DA]">
                    {activeScan.tls.validTo ?? '—'}
                  </td>
                </tr>
                {activeScan.tls.error && (
                  <tr>
                    <th className="py-2.5 px-4 font-medium text-[#E06C75]">TLS Error</th>
                    <td className="py-2.5 px-4 font-mono text-[#E06C75]">
                      {activeScan.tls.error}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </section>

          {/* TLS Findings */}
          <section className="bg-[#13171C] border border-[#232931] rounded-md overflow-hidden">
            <div className="px-4 py-3 border-b border-[#232931]">
              <h2 className="text-sm font-semibold text-[#E6EAEF]">
                TLS &amp; HTTPS Findings ({tlsFindings.length})
              </h2>
            </div>
            {tlsFindings.length === 0 ? (
              <p className="px-4 py-6 text-xs text-[#8B95A5]">
                No TLS or HTTPS issues were flagged in this assessment.
              </p>
            ) : (
              <div className="divide-y divide-[#1E242B]">
                {tlsFindings.map((f) => (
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
            )}
          </section>

          {/* All Scanned Hosts TLS Comparison */}
          {scans.length > 1 && (
            <section className="bg-[#13171C] border border-[#232931] rounded-md overflow-hidden">
              <div className="px-4 py-3 border-b border-[#232931]">
                <h2 className="text-sm font-semibold text-[#E6EAEF]">
                  Recorded Hosts TLS Summary ({scans.length})
                </h2>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-[#232931] bg-[#0F1216] text-[#8B95A5]">
                      <th className="py-2.5 px-4 font-medium">Host</th>
                      <th className="py-2.5 px-4 font-medium">HTTPS</th>
                      <th className="py-2.5 px-4 font-medium">Protocol</th>
                      <th className="py-2.5 px-4 font-medium">Verified</th>
                      <th className="py-2.5 px-4 font-medium text-right">Expiry</th>
                      <th className="py-2.5 px-4 font-medium text-right">Scanned</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1E242B]">
                    {scans.map((scan) => (
                      <tr
                        key={scan.id}
                        onClick={() => setSelectedScanId(scan.id)}
                        className={`cursor-pointer ${
                          scan.id === activeScan.id
                            ? 'bg-[#191F26]'
                            : 'hover:bg-[#191F26]/50'
                        }`}
                      >
                        <td className="py-2.5 px-4 font-mono text-[#E6EAEF]">
                          {scan.hostname}
                        </td>
                        <td className="py-2.5 px-4">
                          <span
                            className={
                              scan.tls.isHttps ? 'text-[#3CC28A]' : 'text-[#E06C75]'
                            }
                          >
                            {scan.tls.isHttps ? 'Yes' : 'No'}
                          </span>
                        </td>
                        <td className="py-2.5 px-4 font-mono text-[#C8D0DA]">
                          {scan.tls.protocol ?? '—'}
                        </td>
                        <td className="py-2.5 px-4 text-[#C8D0DA]">
                          {scan.tls.authorized ? 'Yes' : scan.tls.error ? 'No' : '—'}
                        </td>
                        <td className="py-2.5 px-4 text-right font-mono tabular-nums text-[#C8D0DA]">
                          {typeof scan.tls.daysRemaining === 'number'
                            ? `${scan.tls.daysRemaining}d`
                            : '—'}
                        </td>
                        <td className="py-2.5 px-4 text-right font-mono text-[#6B7685]">
                          {formatShortTimestamp(scan.timestamp)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}
        </>
      )}
    </div>
  );
}

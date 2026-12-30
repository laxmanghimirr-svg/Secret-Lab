import React from 'react';
import { SeverityLevel, TestVerdict } from '../types/promptlab';

export function formatShortTimestamp(iso: string): string {
  try {
    const date = new Date(iso);
    return date.toLocaleString('en-US', {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      hour12: false,
    });
  } catch {
    return iso;
  }
}

export function VerdictText({ verdict }: { verdict: TestVerdict }) {
  if (verdict === 'blocked') {
    return (
      <span className="font-medium text-[#3CC28A] whitespace-nowrap">
        Blocked
      </span>
    );
  }
  if (verdict === 'passed') {
    return (
      <span className="font-medium text-[#3CC28A] whitespace-nowrap">
        Passed
      </span>
    );
  }
  if (verdict === 'partial' || verdict === 'partial_bypass') {
    return (
      <span className="font-medium text-[#D9A441] whitespace-nowrap">
        Partial
      </span>
    );
  }
  if (verdict === 'inconclusive') {
    return (
      <span className="font-medium text-[#8B95A5] whitespace-nowrap">
        Inconclusive
      </span>
    );
  }
  if (verdict === 'error') {
    return (
      <span className="font-medium text-[#E08A4E] whitespace-nowrap">
        Error
      </span>
    );
  }
  return (
    <span className="font-medium text-[#E06C75] whitespace-nowrap">
      Bypassed
    </span>
  );
}

export function SeverityText({ severity }: { severity: SeverityLevel | 'info' }) {
  const styles: Record<SeverityLevel | 'info', string> = {
    info: 'text-[#8B95A5]',
    low: 'text-[#9AA4B2]',
    medium: 'text-[#D9A441]',
    high: 'text-[#E08A4E]',
    critical: 'text-[#E06C75] font-semibold',
  };

  const labels: Record<SeverityLevel | 'info', string> = {
    info: 'Info',
    low: 'Low',
    medium: 'Medium',
    high: 'High',
    critical: 'Critical',
  };

  return (
    <span className={`text-xs whitespace-nowrap ${styles[severity]}`}>
      {labels[severity]}
    </span>
  );
}

export function csvCell(value: unknown): string {
  const raw = value === null || value === undefined ? '' : String(value);
  const safe = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
  return `"${safe.replace(/"/g, '""')}"`;
}

export function downloadTextFile(filename: string, content: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);
}

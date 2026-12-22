import React, { useState } from 'react';
import { Check, Copy } from 'lucide-react';
import type { FindingSeverity, McpVerdict } from '../engine/genieRailEngine';

export function SeverityBadge({ severity }: { severity: FindingSeverity | string }) {
  const styles: Record<string, string> = {
    critical: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
    high: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
    medium: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40',
    low: 'bg-slate-700/60 text-slate-300 border-slate-600/60',
  };
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-mono font-semibold uppercase tracking-wide border ${
        styles[severity] ?? styles.low
      }`}
    >
      {severity}
    </span>
  );
}

export function VerdictBadge({ verdict, size = 'sm' }: { verdict: McpVerdict | string; size?: 'sm' | 'lg' }) {
  const styles: Record<string, string> = {
    blocked: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
    confirmation_needed: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
    allowed: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
  };
  const labels: Record<string, string> = {
    blocked: 'BLOCKED',
    confirmation_needed: 'CONFIRMATION NEEDED',
    allowed: 'ALLOWED',
  };
  const sizing = size === 'lg' ? 'px-3 py-1 text-xs' : 'px-2 py-0.5 text-[11px]';
  return (
    <span
      className={`inline-flex items-center rounded font-mono font-semibold tracking-wide border ${sizing} ${
        styles[verdict] ?? 'bg-slate-800 text-slate-300 border-slate-700'
      }`}
    >
      {labels[verdict] ?? verdict.toUpperCase()}
    </span>
  );
}

export function MethodBadge({ method }: { method: string }) {
  const upper = method.toUpperCase();
  const styles: Record<string, string> = {
    GET: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30',
    POST: 'bg-indigo-500/15 text-indigo-300 border-indigo-500/30',
    PATCH: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    PUT: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    DELETE: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
  };
  return (
    <span
      className={`inline-flex items-center justify-center min-w-[54px] px-1.5 py-0.5 rounded text-[11px] font-mono font-semibold border ${
        styles[upper] ?? 'bg-slate-800 text-slate-300 border-slate-700'
      }`}
    >
      {upper}
    </span>
  );
}

export function CopyButton({ text, label = 'Copy' }: { text: string; label?: string }) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    } catch {
      // Clipboard may be unavailable in restricted contexts
    }
  };

  return (
    <button
      type="button"
      onClick={handleCopy}
      className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition-colors cursor-pointer"
    >
      {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5 text-slate-400" />}
      <span>{copied ? 'Copied' : label}</span>
    </button>
  );
}

export function SectionCard({
  title,
  subtitle,
  action,
  children,
  className = '',
}: {
  title: string;
  subtitle?: string;
  action?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <section className={`rounded-xl bg-slate-900/90 border border-slate-800 shadow-sm ${className}`}>
      <div className="flex flex-wrap items-start justify-between gap-3 px-5 py-4 border-b border-slate-800/80">
        <div>
          <h3 className="text-sm font-semibold text-slate-100 tracking-tight">{title}</h3>
          {subtitle && <p className="text-xs text-slate-400 mt-0.5">{subtitle}</p>}
        </div>
        {action && <div className="flex items-center gap-2">{action}</div>}
      </div>
      <div className="p-5">{children}</div>
    </section>
  );
}

export function DigestChip({ hash, label = 'SHA-256' }: { hash: string; label?: string }) {
  return (
    <div className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-slate-950 border border-slate-800 text-[11px] font-mono text-slate-400">
      <span className="text-slate-500">{label}</span>
      <span className="text-cyan-300" title={hash}>
        {hash.slice(0, 14)}…
      </span>
    </div>
  );
}

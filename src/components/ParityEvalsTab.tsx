import { useMemo, useState } from 'react';
import {
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Cpu,
  Database,
  Layers,
  Server,
  XCircle,
} from 'lucide-react';
import {
  canonicalJson,
  dispatchEvalCase,
  type EvalCase,
  type LiveAuditSnapshot,
} from '../engine/genieRailEngine';
import { SectionCard } from './ui';

interface ParityEvalsTabProps {
  evalVersion: string;
  cases: EvalCase[];
  liveSnapshot: LiveAuditSnapshot;
}

const ENGINE_FILTERS = ['all', 'genie', 'mcp_policy', 'sync_triage', 'sentry_url', 'live_audit'] as const;
type EngineFilter = (typeof ENGINE_FILTERS)[number];

interface EvaluatedRow {
  evalCase: EvalCase;
  output: unknown;
  computedSha: string;
  expectedSha: string | null;
  status: 'pass' | 'fail' | 'unverified';
  error?: string;
}

export function ParityEvalsTab({ evalVersion, cases, liveSnapshot }: ParityEvalsTabProps) {
  const [engineFilter, setEngineFilter] = useState<EngineFilter>('all');
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const evaluated: EvaluatedRow[] = useMemo(() => {
    return cases.map((c) => {
      try {
        const res = dispatchEvalCase(c, liveSnapshot);
        const expected = c.expected_sha256 ?? null;
        const status: 'pass' | 'fail' | 'unverified' =
          expected === null ? 'unverified' : res.sha256 === expected ? 'pass' : 'fail';
        return {
          evalCase: c,
          output: res.output,
          computedSha: res.sha256,
          expectedSha: expected,
          status,
        };
      } catch (err) {
        return {
          evalCase: c,
          output: null,
          computedSha: '',
          expectedSha: c.expected_sha256 ?? null,
          status: 'fail',
          error: err instanceof Error ? err.message : String(err),
        };
      }
    });
  }, [cases, liveSnapshot]);

  const counts = useMemo(() => {
    const byEngine: Record<string, number> = {};
    let passed = 0;
    let failed = 0;
    for (const row of evaluated) {
      byEngine[row.evalCase.engine] = (byEngine[row.evalCase.engine] ?? 0) + 1;
      if (row.status === 'pass') passed += 1;
      if (row.status === 'fail') failed += 1;
    }
    return { total: evaluated.length, passed, failed, byEngine };
  }, [evaluated]);

  const visibleRows = useMemo(() => {
    if (engineFilter === 'all') return evaluated;
    return evaluated.filter((r) => r.evalCase.engine === engineFilter);
  }, [evaluated, engineFilter]);

  return (
    <div className="space-y-5">
      {/* Parity Evals Runner */}
      <SectionCard
        title={`Cross-Language SHA-256 Parity Eval Suite (v${evalVersion})`}
        subtitle="Synchronously runs every case in src/data/evalCases.json through the TypeScript engine and verifies bit-exact canonical JSON SHA-256 against Python."
        action={
          <div className="flex items-center gap-2">
            {counts.total === 0 ? (
              <span className="px-2.5 py-1 rounded text-xs font-mono bg-cyan-500/15 text-cyan-300 border border-cyan-500/35">
                Awaiting evalCases.json population
              </span>
            ) : counts.failed === 0 ? (
              <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded text-xs font-mono font-bold bg-emerald-500/15 text-emerald-300 border border-emerald-500/40">
                <CheckCircle2 className="w-3.5 h-3.5" />
                {counts.passed}/{counts.total} SHA-256 EXACT MATCH
              </span>
            ) : (
              <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded text-xs font-mono font-bold bg-rose-500/15 text-rose-300 border border-rose-500/40">
                <XCircle className="w-3.5 h-3.5" />
                {counts.failed} MISMATCH(ES)
              </span>
            )}
          </div>
        }
      >
        {/* Engine filter pills */}
        <div className="flex flex-wrap gap-2 mb-4">
          {ENGINE_FILTERS.map((eng) => {
            const cnt = eng === 'all' ? counts.total : (counts.byEngine[eng] ?? 0);
            const active = engineFilter === eng;
            return (
              <button
                key={eng}
                type="button"
                onClick={() => setEngineFilter(eng)}
                className={`px-3 py-1.5 rounded-lg text-xs font-mono border transition-colors cursor-pointer ${
                  active
                    ? 'bg-indigo-500/20 text-indigo-200 border-indigo-500/50'
                    : 'bg-slate-950 text-slate-400 border-slate-800 hover:border-slate-700'
                }`}
              >
                {eng} ({cnt})
              </button>
            );
          })}
        </div>

        {visibleRows.length === 0 ? (
          <div className="p-6 rounded-lg bg-slate-950/70 border border-slate-800 text-center">
            <div className="text-sm font-medium text-slate-200">
              {counts.total === 0
                ? 'No eval cases loaded in src/data/evalCases.json yet'
                : `No cases matching engine "${engineFilter}"`}
            </div>
            <p className="text-xs text-slate-400 mt-1 max-w-xl mx-auto">
              The TypeScript parity engine (genieRailEngine.ts) is wired and ready. Drop any number
              of Python-generated cases with <code className="text-cyan-300">expected_sha256</code>{' '}
              into <code className="text-cyan-300">src/data/evalCases.json</code> to verify 100%
              cross-language digest identity instantaneously in-browser and in Vitest.
            </p>
          </div>
        ) : (
          <div className="rounded-lg border border-slate-800 bg-slate-950/60 overflow-hidden">
            <div className="max-h-[420px] overflow-y-auto divide-y divide-slate-800/70">
              {visibleRows.map((row) => {
                const isOpen = expandedId === row.evalCase.id;
                return (
                  <div key={row.evalCase.id}>
                    <button
                      type="button"
                      onClick={() => setExpandedId(isOpen ? null : row.evalCase.id)}
                      className="w-full flex flex-wrap items-center justify-between gap-3 px-4 py-2.5 text-left hover:bg-slate-900/70 transition-colors cursor-pointer"
                    >
                      <div className="flex items-center gap-2.5 min-w-0">
                        {isOpen ? (
                          <ChevronDown className="w-4 h-4 text-slate-500 shrink-0" />
                        ) : (
                          <ChevronRight className="w-4 h-4 text-slate-500 shrink-0" />
                        )}
                        <span className="font-mono text-xs font-semibold text-slate-100">
                          {row.evalCase.id}
                        </span>
                        <span className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-800 text-[10px] font-mono text-cyan-300">
                          {row.evalCase.engine}
                        </span>
                        {row.evalCase.title && (
                          <span className="text-xs text-slate-400 truncate">
                            {row.evalCase.title}
                          </span>
                        )}
                      </div>

                      <div className="flex items-center gap-3 shrink-0">
                        <span className="font-mono text-[11px] text-slate-400">
                          {row.computedSha.slice(0, 14)}…
                        </span>
                        {row.status === 'pass' ? (
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-mono font-semibold bg-emerald-500/15 text-emerald-300 border border-emerald-500/40">
                            <CheckCircle2 className="w-3 h-3" />
                            PASS
                          </span>
                        ) : row.status === 'fail' ? (
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-mono font-semibold bg-rose-500/15 text-rose-300 border border-rose-500/40">
                            <XCircle className="w-3 h-3" />
                            FAIL
                          </span>
                        ) : (
                          <span className="px-2 py-0.5 rounded text-[11px] font-mono bg-slate-800 text-slate-300">
                            COMPUTED
                          </span>
                        )}
                      </div>
                    </button>

                    {isOpen && (
                      <div className="px-5 pb-4 pt-2 bg-slate-950 border-t border-slate-800/70 space-y-3">
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-[11px] font-mono">
                          <div className="p-2.5 rounded bg-slate-900 border border-slate-800 break-all">
                            <span className="text-slate-500">computed_sha256: </span>
                            <span className="text-cyan-300">{row.computedSha || 'error'}</span>
                          </div>
                          <div className="p-2.5 rounded bg-slate-900 border border-slate-800 break-all">
                            <span className="text-slate-500">expected_sha256: </span>
                            <span
                              className={
                                row.status === 'pass'
                                  ? 'text-emerald-300'
                                  : row.status === 'fail'
                                    ? 'text-rose-300'
                                    : 'text-slate-400'
                              }
                            >
                              {row.expectedSha ?? '(none)'}
                            </span>
                          </div>
                        </div>

                        {row.error ? (
                          <div className="p-3 rounded bg-rose-500/15 border border-rose-500/40 text-xs font-mono text-rose-200">
                            {row.error}
                          </div>
                        ) : (
                          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
                            <div>
                              <div className="text-[10px] font-mono uppercase text-slate-500 mb-1">
                                Case Input
                              </div>
                              <pre className="p-3 rounded bg-slate-900 border border-slate-800 text-[11px] font-mono text-slate-300 overflow-x-auto max-h-60 overflow-y-auto">
                                {JSON.stringify(row.evalCase.input, null, 2)}
                              </pre>
                            </div>
                            <div>
                              <div className="text-[10px] font-mono uppercase text-slate-500 mb-1">
                                Deterministic Output
                              </div>
                              <pre className="p-3 rounded bg-slate-900 border border-slate-800 text-[11px] font-mono text-emerald-200 overflow-x-auto max-h-60 overflow-y-auto">
                                {JSON.stringify(row.output, null, 2)}
                              </pre>
                            </div>
                          </div>
                        )}

                        {!row.error && (
                          <div className="p-2.5 rounded bg-slate-900/70 border border-slate-800 text-[10px] font-mono text-slate-400 break-all">
                            <span className="text-slate-500">canonical_json: </span>
                            {canonicalJson(row.output)}
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </SectionCard>

      {/* Architecture Reference: Python Flask + Pydantic v2 + PostgreSQL + stdio MCP Server */}
      <SectionCard
        title="Full-Stack Verification Architecture Reference"
        subtitle="How GenieRail's deterministic parity core connects the browser workbench, Flask + Pydantic v2 backend, PostgreSQL ledger, and local stdio MCP server."
      >
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
          <div className="p-4 rounded-xl bg-slate-950/80 border border-slate-800">
            <div className="flex items-center gap-2 text-indigo-300 mb-2">
              <Cpu className="w-4 h-4" />
              <span className="text-xs font-mono font-bold uppercase">Parity Core</span>
            </div>
            <div className="text-sm font-semibold text-slate-100">
              Python 3 stdlib &harr; TypeScript
            </div>
            <p className="text-xs text-slate-400 mt-1.5 leading-relaxed">
              Identical <code className="text-cyan-300">canonical_json()</code> + SHA-256 across{' '}
              <code className="text-slate-300">python/genie_rail_engine.py</code> and{' '}
              <code className="text-slate-300">src/engine/genieRailEngine.ts</code> with zero
              third-party hash drift.
            </p>
          </div>

          <div className="p-4 rounded-xl bg-slate-950/80 border border-slate-800">
            <div className="flex items-center gap-2 text-cyan-300 mb-2">
              <Server className="w-4 h-4" />
              <span className="text-xs font-mono font-bold uppercase">Flask Control Plane</span>
            </div>
            <div className="text-sm font-semibold text-slate-100">
              REST Gate &amp; Approval API
            </div>
            <p className="text-xs text-slate-400 mt-1.5 leading-relaxed">
              Flask 3.1 + Pydantic v2 backend exposing <code className="text-cyan-300">/health</code>,{' '}
              <code className="text-cyan-300">/api/genie/audit</code>,{' '}
              <code className="text-cyan-300">/api/mcp/evaluate</code>,{' '}
              <code className="text-cyan-300">/api/sync/triage</code>, and{' '}
              <code className="text-cyan-300">/api/genie/approvals/&#123;id&#125;/decide</code> enforcing HTTP
              409 immutability &amp; <code className="text-slate-300">Idempotency-Key</code>.
            </p>
          </div>

          <div className="p-4 rounded-xl bg-slate-950/80 border border-slate-800">
            <div className="flex items-center gap-2 text-emerald-300 mb-2">
              <Database className="w-4 h-4" />
              <span className="text-xs font-mono font-bold uppercase">PostgreSQL Ledger</span>
            </div>
            <div className="text-sm font-semibold text-slate-100">
              Keyed on stacksync_record_id
            </div>
            <p className="text-xs text-slate-400 mt-1.5 leading-relaxed">
              Persists immutable approval decisions, committed idempotency receipts, failed-vs-latest
              sync diffs, and destination match-key indexes keyed by{' '}
              <code className="text-emerald-300">stacksync_record_id</code>.
            </p>
          </div>

          <div className="p-4 rounded-xl bg-slate-950/80 border border-slate-800">
            <div className="flex items-center gap-2 text-amber-300 mb-2">
              <Layers className="w-4 h-4" />
              <span className="text-xs font-mono font-bold uppercase">stdio MCP Server</span>
            </div>
            <div className="text-sm font-semibold text-slate-100">
              Agent Tooling over JSON-RPC
            </div>
            <p className="text-xs text-slate-400 mt-1.5 leading-relaxed">
              Exposes all 5 deterministic verifiers as MCP tools so Claude Code, Cursor, or
              Stacksync Genies can pre-flight <code className="text-amber-300">genies_save</code>,
              policies, and retries before touching production SaaS apps.
            </p>
          </div>
        </div>
      </SectionCard>
    </div>
  );
}

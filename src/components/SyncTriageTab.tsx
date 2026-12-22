import {
  AlertTriangle,
  ArrowLeftRight,
  Clock,
  CopyCheck,
  Flame,
  GitCompare,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import {
  digestResult,
  type SyncIssueInput,
  type SyncTriageResult,
} from '../engine/genieRailEngine';
import { SYNC_PRESETS } from '../data/scenarios';
import { DigestChip, SectionCard } from './ui';

interface SyncTriageTabProps {
  presetId: string;
  issue: SyncIssueInput;
  result: SyncTriageResult;
  onSelectPreset: (presetId: string) => void;
  onUpdateIssue: (next: SyncIssueInput) => void;
}

const CATEGORY_STYLE: Record<string, string> = {
  TRANSIENT_RATE_LIMIT: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  TRANSIENT_UPSTREAM: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  TRANSIENT_LOCK: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40',
  AUTH_REAUTH_REQUIRED: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
  SCHEMA_DRIFT_RENAME: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
  DUPLICATE_CONFLICT: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
  VALIDATION_MISSING_FIELD: 'bg-indigo-500/15 text-indigo-300 border-indigo-500/40',
  UNKNOWN_STRUCTURAL: 'bg-slate-700/60 text-slate-300 border-slate-600',
};

const ALL_RESOLUTIONS = ['retry', 'revert', 'ignore'] as const;

export function SyncTriageTab({
  presetId,
  issue,
  result,
  onSelectPreset,
  onUpdateIssue,
}: SyncTriageTabProps) {
  const resultHash = digestResult(result);
  const attempt = Math.max(1, Math.trunc(Number(issue.attempt || 1)));
  const retryAfterS = Number(issue.rate_limiter?.retry_after_s || 0);
  const heldDeletes = Math.trunc(Number(issue.delete_protection_held_count || 0));
  const cascadeChildren = Math.trunc(Number(issue.cascade_children_count || 0));
  const destRecords = issue.dest_existing_records ?? [];
  const matchKeys = issue.match_keys ?? [];

  const backoffSteps = [1, 2, 3, 4, 5, 6, 7].map((step) => {
    const expMs = Math.min(60000, 1000 * Math.pow(2, step - 1));
    const effMs = result.auto_retry_eligible ? Math.max(expMs, Math.round(retryAfterS * 1000)) : 0;
    return { step, expMs, effMs };
  });

  const blastPct = Math.min(100, Math.round((result.delete_protection_blast_radius / 100) * 100));
  const blastColor =
    result.delete_protection_blast_radius === 0
      ? 'bg-emerald-500'
      : result.delete_protection_blast_radius < 20
        ? 'bg-amber-500'
        : 'bg-rose-500';

  return (
    <div className="space-y-5">
      {/* 6 Sync Issue Presets */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
        {SYNC_PRESETS.map((preset) => {
          const selected = preset.id === presetId;
          return (
            <button
              key={preset.id}
              type="button"
              onClick={() => onSelectPreset(preset.id)}
              className={`text-left p-3.5 rounded-xl border transition-all cursor-pointer ${
                selected
                  ? 'bg-indigo-500/10 border-indigo-500/60 shadow-sm shadow-indigo-500/10'
                  : 'bg-slate-900/70 border-slate-800 hover:border-slate-700 hover:bg-slate-900'
              }`}
            >
              <div className="flex items-start justify-between gap-2">
                <span className="text-xs font-semibold text-slate-100">{preset.label}</span>
                <span
                  className={`shrink-0 text-[10px] font-mono px-2 py-0.5 rounded border ${
                    selected
                      ? 'bg-indigo-500/20 text-indigo-200 border-indigo-500/40'
                      : 'bg-slate-950 text-slate-400 border-slate-800'
                  }`}
                >
                  {preset.badge}
                </span>
              </div>
              <p className="text-[11px] text-slate-400 mt-1.5 leading-relaxed">{preset.summary}</p>
            </button>
          );
        })}
      </div>

      {/* Live Classification Summary Banner */}
      <div className="rounded-xl bg-slate-900/90 border border-slate-800 p-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex flex-wrap items-center gap-3">
            <span
              className={`px-3 py-1 rounded-md text-xs font-mono font-bold border ${
                CATEGORY_STYLE[result.category] ?? CATEGORY_STYLE.UNKNOWN_STRUCTURAL
              }`}
            >
              {result.category}
            </span>
            <span
              className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-mono border ${
                result.auto_retry_eligible
                  ? 'bg-emerald-500/10 text-emerald-300 border-emerald-500/35'
                  : 'bg-slate-950 text-slate-400 border-slate-800'
              }`}
            >
              {result.auto_retry_eligible ? (
                <ShieldCheck className="w-3.5 h-3.5" />
              ) : (
                <ShieldAlert className="w-3.5 h-3.5" />
              )}
              auto_retry: {String(result.auto_retry_eligible)}
            </span>
            <span className="px-2.5 py-1 rounded-md text-xs font-mono bg-indigo-500/15 text-indigo-200 border border-indigo-500/40">
              recommended: <strong>{result.recommended_resolution}</strong>
            </span>
          </div>
          <DigestChip hash={resultHash} />
        </div>

        {/* Direction-enforced Allowed Resolutions + Warnings */}
        <div className="mt-4 pt-4 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-4">
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1.5 text-xs text-slate-400 mr-1">
              <ArrowLeftRight className="w-3.5 h-3.5 text-cyan-400" />
              Allowed Resolutions ({issue.direction}):
            </span>
            {ALL_RESOLUTIONS.map((res) => {
              const allowed = result.allowed_resolutions.includes(res);
              return (
                <span
                  key={res}
                  className={`px-2.5 py-1 rounded-md text-xs font-mono font-semibold border ${
                    allowed
                      ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                      : 'bg-slate-950/60 text-slate-600 border-slate-800/80 line-through'
                  }`}
                >
                  {res}
                </span>
              );
            })}
          </div>

          <div className="flex flex-wrap gap-1.5">
            {result.warnings.length === 0 ? (
              <span className="text-xs font-mono text-emerald-400">0 operational warnings</span>
            ) : (
              result.warnings.map((w) => (
                <span
                  key={w}
                  className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-mono bg-rose-500/15 text-rose-300 border border-rose-500/35"
                >
                  <AlertTriangle className="w-3 h-3" />
                  {w}
                </span>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Main 2-column Triage Workbench */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* Left: Editable Parameters & Exponential Backoff Visualizer */}
        <div className="xl:col-span-5 space-y-5">
          <SectionCard
            title="Issue Parameters"
            subtitle="Adjust HTTP status, direction, sync state, retry attempt, Retry-After & Delete Protection counts."
          >
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-[11px] font-mono text-slate-400 mb-1">
                  HTTP Status Code
                </label>
                <input
                  type="number"
                  value={issue.status_code ?? 0}
                  onChange={(e) =>
                    onUpdateIssue({ ...issue, status_code: Number(e.target.value) || 0 })
                  }
                  className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 focus:border-indigo-500 focus:outline-none text-xs font-mono text-slate-100"
                />
              </div>

              <div>
                <label className="block text-[11px] font-mono text-slate-400 mb-1">Action</label>
                <select
                  value={issue.action ?? 'update'}
                  onChange={(e) => onUpdateIssue({ ...issue, action: e.target.value })}
                  className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 focus:border-indigo-500 focus:outline-none text-xs font-mono text-slate-100"
                >
                  <option value="create">create</option>
                  <option value="update">update</option>
                  <option value="delete">delete</option>
                </select>
              </div>

              <div>
                <label className="block text-[11px] font-mono text-slate-400 mb-1">Direction</label>
                <select
                  value={issue.direction ?? 'two_way'}
                  onChange={(e) => onUpdateIssue({ ...issue, direction: e.target.value })}
                  className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 focus:border-indigo-500 focus:outline-none text-xs font-mono text-slate-100"
                >
                  <option value="two_way">two_way</option>
                  <option value="one_way_to_dest">one_way_to_dest</option>
                  <option value="one_way_to_source">one_way_to_source</option>
                </select>
              </div>

              <div>
                <label className="block text-[11px] font-mono text-slate-400 mb-1">
                  Sync Status
                </label>
                <select
                  value={issue.sync_status ?? 'running'}
                  onChange={(e) => onUpdateIssue({ ...issue, sync_status: e.target.value })}
                  className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 focus:border-indigo-500 focus:outline-none text-xs font-mono text-slate-100"
                >
                  <option value="running">running</option>
                  <option value="paused_temporarily">paused_temporarily</option>
                  <option value="stopped">stopped</option>
                </select>
              </div>

              <div>
                <label className="block text-[11px] font-mono text-slate-400 mb-1">
                  Retry Attempt (1–7): <strong className="text-cyan-300">{attempt}</strong>
                </label>
                <input
                  type="range"
                  min={1}
                  max={7}
                  value={attempt}
                  onChange={(e) => onUpdateIssue({ ...issue, attempt: Number(e.target.value) })}
                  className="w-full accent-indigo-500 cursor-pointer"
                />
              </div>

              <div>
                <label className="block text-[11px] font-mono text-slate-400 mb-1">
                  Retry-After (seconds)
                </label>
                <input
                  type="number"
                  min={0}
                  step={1}
                  value={retryAfterS}
                  onChange={(e) =>
                    onUpdateIssue({
                      ...issue,
                      rate_limiter: { retry_after_s: Math.max(0, Number(e.target.value) || 0) },
                    })
                  }
                  className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 focus:border-indigo-500 focus:outline-none text-xs font-mono text-slate-100"
                />
              </div>

              <div>
                <label className="block text-[11px] font-mono text-slate-400 mb-1">
                  Held Deletes (Parents)
                </label>
                <input
                  type="number"
                  min={0}
                  value={heldDeletes}
                  onChange={(e) =>
                    onUpdateIssue({
                      ...issue,
                      delete_protection_held_count: Math.max(0, Number(e.target.value) || 0),
                    })
                  }
                  className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 focus:border-indigo-500 focus:outline-none text-xs font-mono text-slate-100"
                />
              </div>

              <div>
                <label className="block text-[11px] font-mono text-slate-400 mb-1">
                  ON DELETE CASCADE Children
                </label>
                <input
                  type="number"
                  min={0}
                  value={cascadeChildren}
                  onChange={(e) =>
                    onUpdateIssue({
                      ...issue,
                      cascade_children_count: Math.max(0, Number(e.target.value) || 0),
                    })
                  }
                  className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 focus:border-indigo-500 focus:outline-none text-xs font-mono text-slate-100"
                />
              </div>
            </div>

            <div className="flex flex-wrap gap-4 mt-4 pt-3.5 border-t border-slate-800/80">
              <label className="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={Boolean(issue.already_ignored)}
                  onChange={(e) =>
                    onUpdateIssue({ ...issue, already_ignored: e.target.checked })
                  }
                  className="rounded border-slate-700 bg-slate-950 accent-indigo-500"
                />
                already_ignored
              </label>
              <label className="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={Boolean(issue.subsequent_source_edit)}
                  onChange={(e) =>
                    onUpdateIssue({ ...issue, subsequent_source_edit: e.target.checked })
                  }
                  className="rounded border-slate-700 bg-slate-950 accent-indigo-500"
                />
                subsequent_source_edit
              </label>
            </div>
          </SectionCard>

          {/* Exponential Backoff Visualizer */}
          <SectionCard
            title="Exponential Backoff & Retry-After Visualizer"
            subtitle="Capped at 60,000 ms; honors upstream Retry-After header floor when higher than 2^(attempt-1)s."
            action={
              <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded bg-slate-950 border border-slate-800 text-xs font-mono text-cyan-300">
                <Clock className="w-3.5 h-3.5" />
                {result.backoff_ms.toLocaleString()} ms
              </span>
            }
          >
            <div className="grid grid-cols-7 gap-2 items-end h-36 pt-4">
              {backoffSteps.map(({ step, expMs, effMs }) => {
                const isCurrent = step === attempt;
                const heightPct = result.auto_retry_eligible
                  ? Math.max(8, Math.round((effMs / 60000) * 100))
                  : 6;
                const flooredByRetryAfter = result.auto_retry_eligible && effMs > expMs;
                return (
                  <div key={step} className="flex flex-col items-center gap-1.5 h-full justify-end">
                    <span className="text-[10px] font-mono text-slate-400">
                      {result.auto_retry_eligible ? `${(effMs / 1000).toFixed(effMs % 1000 === 0 ? 0 : 1)}s` : '0s'}
                    </span>
                    <div className="w-full flex-1 flex items-end">
                      <div
                        className={`w-full rounded-t transition-all duration-300 ${
                          !result.auto_retry_eligible
                            ? 'bg-slate-800'
                            : isCurrent
                              ? flooredByRetryAfter
                                ? 'bg-amber-400 ring-2 ring-amber-400/40'
                                : 'bg-indigo-400 ring-2 ring-indigo-400/40'
                              : flooredByRetryAfter
                                ? 'bg-amber-500/40'
                                : 'bg-indigo-500/35'
                        }`}
                        style={{ height: `${heightPct}%` }}
                      />
                    </div>
                    <span
                      className={`text-[10px] font-mono ${
                        isCurrent ? 'text-cyan-300 font-bold' : 'text-slate-500'
                      }`}
                    >
                      #{step}
                    </span>
                  </div>
                );
              })}
            </div>
            <div className="flex items-center justify-between text-[11px] font-mono text-slate-500 mt-3 pt-2.5 border-t border-slate-800/70">
              <span>
                {result.auto_retry_eligible
                  ? `Active attempt #${attempt}: wait ${result.backoff_ms} ms`
                  : 'Structural / auth error — auto-retry disabled (backoff 0 ms)'}
              </span>
              {retryAfterS > 0 && result.auto_retry_eligible && (
                <span className="text-amber-300">Retry-After floor: {retryAfterS}s</span>
              )}
            </div>
          </SectionCard>
        </div>

        {/* Right: Delta Diff, Destination Match-Key Collisions & Delete Blast Radius */}
        <div className="xl:col-span-7 space-y-5">
          {/* Failed vs Latest Source Record Delta Diff */}
          <SectionCard
            title="Failed Snapshot vs Latest Source Record Delta"
            subtitle="Stacksync retry reads the LATEST source record values — not the historical failed payload."
            action={
              <span className="inline-flex items-center gap-1.5 text-xs font-mono text-slate-400">
                <GitCompare className="w-3.5 h-3.5 text-cyan-400" />
                {result.latest_vs_failed_diff.length} field drift(s)
              </span>
            }
          >
            {result.latest_vs_failed_diff.length === 0 ? (
              <div className="text-xs font-mono text-slate-400 bg-slate-950/60 border border-slate-800 rounded-lg p-3.5">
                No drift between failed snapshot and latest source record.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-slate-800 text-[11px] font-mono uppercase text-slate-400">
                      <th className="py-2 pr-3">Field</th>
                      <th className="py-2 px-3">Failed Snapshot Value</th>
                      <th className="py-2 pl-3">Latest Source Value (Sent on Retry)</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70 font-mono text-xs">
                    {result.latest_vs_failed_diff.map((d) => (
                      <tr key={d.field}>
                        <td className="py-2 pr-3 text-slate-200 font-semibold">{d.field}</td>
                        <td className="py-2 px-3">
                          <span className="px-2 py-0.5 rounded bg-rose-500/15 text-rose-300 border border-rose-500/30">
                            {JSON.stringify(d.failed_value)}
                          </span>
                        </td>
                        <td className="py-2 pl-3">
                          <span className="px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
                            {JSON.stringify(d.latest_value)}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </SectionCard>

          {/* Destination Match-Key Duplicate Collision Table */}
          <SectionCard
            title="Destination Match-Key Duplicate Pre-Check"
            subtitle={`Match keys: ${matchKeys.length > 0 ? matchKeys.join(', ') : 'none'} · Prevents retrying a failed create that already exists in destination.`}
            action={
              result.duplicate_risk ? (
                <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded text-xs font-mono font-semibold bg-rose-500/15 text-rose-300 border border-rose-500/40">
                  <CopyCheck className="w-3.5 h-3.5" />
                  COLLISION ({result.duplicate_match_ids.length})
                </span>
              ) : (
                <span className="text-xs font-mono text-emerald-400">No duplicate collision</span>
              )
            }
          >
            {destRecords.length === 0 ? (
              <div className="text-xs font-mono text-slate-500 bg-slate-950/60 border border-slate-800 rounded-lg p-3.5">
                No destination records queried for this preset (try &ldquo;Salesforce Failed Create — Duplicate Risk&rdquo;).
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-slate-800 text-[11px] font-mono uppercase text-slate-400">
                      <th className="py-2 pr-3">stacksync_record_id</th>
                      <th className="py-2 px-3">Record Fields</th>
                      <th className="py-2 pl-3">Pre-Check</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70 font-mono text-xs">
                    {destRecords.map((rec, idx) => {
                      const rid = String(rec.stacksync_record_id || rec.id || `dest_row_${idx}`);
                      const isCollision = result.duplicate_match_ids.includes(rid);
                      return (
                        <tr
                          key={rid}
                          className={isCollision ? 'bg-rose-500/10' : 'hover:bg-slate-950/40'}
                        >
                          <td className="py-2 pr-3 text-cyan-300 font-semibold">{rid}</td>
                          <td className="py-2 px-3 text-slate-300 break-all">
                            {JSON.stringify(rec)}
                          </td>
                          <td className="py-2 pl-3 whitespace-nowrap">
                            {isCollision ? (
                              <span className="px-2 py-0.5 rounded bg-rose-500/20 text-rose-200 border border-rose-500/40 text-[11px]">
                                DUPLICATE MATCH
                              </span>
                            ) : (
                              <span className="text-slate-500 text-[11px]">distinct</span>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </SectionCard>

          {/* Delete Protection ON DELETE CASCADE Blast-Radius Gauge */}
          <SectionCard
            title="Delete Protection ON DELETE CASCADE Blast-Radius Gauge"
            subtitle="Estimates total rows destroyed if held deletes are flushed across foreign-key child tables."
            action={
              <span
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded text-xs font-mono font-bold border ${
                  result.delete_protection_blast_radius > 0
                    ? 'bg-rose-500/15 text-rose-300 border-rose-500/40'
                    : 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35'
                }`}
              >
                <Flame className="w-3.5 h-3.5" />
                {result.delete_protection_blast_radius} total row(s)
              </span>
            }
          >
            <div className="space-y-3">
              <div className="w-full h-3 rounded-full bg-slate-800 overflow-hidden">
                <div
                  className={`h-full rounded-full transition-all duration-300 ${blastColor}`}
                  style={{ width: `${Math.max(result.delete_protection_blast_radius > 0 ? 6 : 0, blastPct)}%` }}
                />
              </div>
              <div className="grid grid-cols-3 gap-3 text-center">
                <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800">
                  <div className="text-[11px] font-mono text-slate-400">Held Parents</div>
                  <div className="text-lg font-mono font-bold text-amber-300 mt-0.5">
                    {heldDeletes}
                  </div>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800">
                  <div className="text-[11px] font-mono text-slate-400">Cascade Children</div>
                  <div className="text-lg font-mono font-bold text-rose-300 mt-0.5">
                    {cascadeChildren}
                  </div>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800">
                  <div className="text-[11px] font-mono text-slate-400">Total Blast Radius</div>
                  <div className="text-lg font-mono font-bold text-slate-100 mt-0.5">
                    {result.delete_protection_blast_radius}
                  </div>
                </div>
              </div>
            </div>
          </SectionCard>
        </div>
      </div>
    </div>
  );
}

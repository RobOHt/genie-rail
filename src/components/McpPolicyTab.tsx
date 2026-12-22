import { useEffect, useState } from 'react';
import { AlertOctagon, EyeOff, ShieldAlert, ShieldCheck, Sparkles } from 'lucide-react';
import {
  digestResult,
  type McpActionType,
  type McpPolicyEvalRequest,
  type McpPolicyEvalResult,
  type PolicyAppAccess,
} from '../engine/genieRailEngine';
import { MCP_PRESETS } from '../data/scenarios';
import { DigestChip, SectionCard, VerdictBadge } from './ui';

interface McpPolicyTabProps {
  presetId: string;
  request: McpPolicyEvalRequest;
  result: McpPolicyEvalResult;
  onSelectPreset: (presetId: string) => void;
  onUpdateRequest: (next: McpPolicyEvalRequest) => void;
}

const HAZARD_META: Record<string, { label: string; desc: string }> = {
  MOST_PERMISSIVE_OVERRIDE: {
    label: 'MOST_PERMISSIVE_OVERRIDE',
    desc: 'A broader group policy nullified a stricter block or confirmation guardrail.',
  },
  DEFAULT_POLICY_FALLBACK_ESCALATION: {
    label: 'DEFAULT_POLICY_FALLBACK_ESCALATION',
    desc: 'Pausing a restrictive custom policy dropped the user back to an open Default Policy.',
  },
  FUTURE_ACTION_EXPANSION: {
    label: 'FUTURE_ACTION_EXPANSION',
    desc: 'all_actions_enabled auto-permitted a newly shipped connector action without review.',
  },
  READ_SCRUB_NULLIFIED: {
    label: 'READ_SCRUB_NULLIFIED',
    desc: 'Hidden fields intersected across allowing policies exposed sensitive columns on read.',
  },
  FREE_TEXT_VALUE_LEAK: {
    label: 'FREE_TEXT_VALUE_LEAK',
    desc: 'Currency amounts or SSNs appeared inside non-hidden free-text fields (e.g. deal_name).',
  },
};

export function McpPolicyTab({
  presetId,
  request,
  result,
  onSelectPreset,
  onUpdateRequest,
}: McpPolicyTabProps) {
  const [payloadText, setPayloadText] = useState(() =>
    JSON.stringify(request.payload ?? {}, null, 2),
  );
  const [recordText, setRecordText] = useState(() =>
    JSON.stringify(request.record_fields ?? {}, null, 2),
  );
  const [payloadErr, setPayloadErr] = useState<string | null>(null);
  const [recordErr, setRecordErr] = useState<string | null>(null);

  useEffect(() => {
    setPayloadText(JSON.stringify(request.payload ?? {}, null, 2));
    setRecordText(JSON.stringify(request.record_fields ?? {}, null, 2));
    setPayloadErr(null);
    setRecordErr(null);
  }, [presetId]);

  const resultHash = digestResult(result);
  const customPolicies = request.custom_policies ?? [];
  const defaultAccess = (request.default_policy?.app_access ?? 'all_apps') as PolicyAppAccess;

  const toggleCustomPolicyActive = (policyId: string) => {
    onUpdateRequest({
      ...request,
      custom_policies: customPolicies.map((p) =>
        p.id === policyId ? { ...p, active: !(p.active ?? true) } : p,
      ),
    });
  };

  const setDefaultPolicyMode = (mode: PolicyAppAccess) => {
    onUpdateRequest({
      ...request,
      default_policy: {
        id: request.default_policy?.id ?? 'default',
        name: request.default_policy?.name ?? 'Default Policy',
        active: true,
        app_access: mode,
        apps: request.default_policy?.apps ?? {},
      },
    });
  };

  const handlePayloadEdit = (text: string) => {
    setPayloadText(text);
    try {
      const parsed = JSON.parse(text);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        setPayloadErr(null);
        onUpdateRequest({ ...request, payload: parsed });
      } else {
        setPayloadErr('Payload must be a JSON object');
      }
    } catch (err) {
      setPayloadErr(err instanceof Error ? err.message : 'Invalid JSON');
    }
  };

  const handleRecordEdit = (text: string) => {
    setRecordText(text);
    try {
      const parsed = JSON.parse(text);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        setRecordErr(null);
        onUpdateRequest({ ...request, record_fields: parsed });
      } else {
        setRecordErr('Record fields must be a JSON object');
      }
    } catch (err) {
      setRecordErr(err instanceof Error ? err.message : 'Invalid JSON');
    }
  };

  const recordKeys = Array.from(
    new Set([
      ...Object.keys(result.redacted_record_permissive),
      ...Object.keys(result.redacted_record_fail_closed),
    ]),
  ).sort();

  return (
    <div className="space-y-5">
      {/* 4 MCP Policy Presets */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3">
        {MCP_PRESETS.map((preset) => {
          const selected = preset.id === presetId;
          return (
            <button
              key={preset.id}
              type="button"
              onClick={() => onSelectPreset(preset.id)}
              className={`text-left p-4 rounded-xl border transition-all cursor-pointer ${
                selected
                  ? 'bg-indigo-500/10 border-indigo-500/60 shadow-sm shadow-indigo-500/10'
                  : 'bg-slate-900/70 border-slate-800 hover:border-slate-700 hover:bg-slate-900'
              }`}
            >
              <div className="flex items-start justify-between gap-2">
                <span className="text-xs font-semibold text-slate-100 leading-snug">
                  {preset.label}
                </span>
              </div>
              <span
                className={`inline-block mt-1.5 text-[10px] font-mono px-2 py-0.5 rounded border ${
                  selected
                    ? 'bg-indigo-500/20 text-indigo-200 border-indigo-500/40'
                    : 'bg-slate-950 text-slate-400 border-slate-800'
                }`}
              >
                {preset.badge}
              </span>
              <p className="text-[11px] text-slate-400 mt-2 leading-relaxed">{preset.summary}</p>
            </button>
          );
        })}
      </div>

      {/* Side-by-Side Comparison Cards + Hazard Badges */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div
          className={`p-5 rounded-xl border ${
            result.escalation_detected
              ? 'bg-rose-950/20 border-rose-500/40'
              : 'bg-slate-900/90 border-slate-800'
          }`}
        >
          <div className="flex items-center justify-between gap-2 mb-3">
            <div>
              <div className="text-[11px] font-mono uppercase tracking-wider text-slate-400">
                Stacksync Live Composition
              </div>
              <h3 className="text-base font-semibold text-slate-100 mt-0.5">
                Most-Permissive-Wins (Allow &gt; Confirm &gt; Block)
              </h3>
            </div>
            <VerdictBadge verdict={result.stacksync_verdict} size="lg" />
          </div>
          <div className="flex flex-wrap items-center gap-3 text-xs font-mono text-slate-300">
            <span>
              fallback:{' '}
              <strong className={result.used_default_fallback ? 'text-amber-300' : 'text-slate-400'}>
                {result.used_default_fallback ? 'DEFAULT POLICY' : 'custom matched'}
              </strong>
            </span>
            <span>
              hidden_fields:{' '}
              <strong className="text-cyan-300">
                {result.permissive_hidden_fields.length > 0
                  ? result.permissive_hidden_fields.join(', ')
                  : 'none'}
              </strong>
            </span>
          </div>
        </div>

        <div className="p-5 rounded-xl border bg-emerald-950/15 border-emerald-500/35">
          <div className="flex items-center justify-between gap-2 mb-3">
            <div>
              <div className="text-[11px] font-mono uppercase tracking-wider text-emerald-400/80">
                GenieRail Recommended Hardening
              </div>
              <h3 className="text-base font-semibold text-slate-100 mt-0.5">
                Fail-Closed Deny-Overrides (Block &gt; Confirm &gt; Allow)
              </h3>
            </div>
            <VerdictBadge verdict={result.fail_closed_verdict} size="lg" />
          </div>
          <div className="flex flex-wrap items-center gap-3 text-xs font-mono text-slate-300">
            <span>
              hidden_fields (union):{' '}
              <strong className="text-emerald-300">
                {result.fail_closed_hidden_fields.length > 0
                  ? result.fail_closed_hidden_fields.join(', ')
                  : 'none'}
              </strong>
            </span>
            {result.free_text_leak_fields.length > 0 && (
              <span className="text-amber-300">
                scrubbed leaks: {result.free_text_leak_fields.join(', ')}
              </span>
            )}
          </div>
        </div>
      </div>

      {/* Hazards Banner */}
      <div className="rounded-xl bg-slate-900/90 border border-slate-800 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
          <div className="flex items-center gap-2">
            {result.hazards.length > 0 ? (
              <AlertOctagon className="w-4 h-4 text-rose-400" />
            ) : (
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
            )}
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-200">
              Policy Composition Hazards ({result.hazards.length})
            </span>
          </div>
          <DigestChip hash={resultHash} />
        </div>
        {result.hazards.length === 0 ? (
          <p className="text-xs text-emerald-300">
            No privilege escalation or read-side data leakage detected between live and fail-closed semantics.
          </p>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2.5">
            {result.hazards.map((hz) => (
              <div
                key={hz}
                className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/35"
              >
                <div className="flex items-center gap-1.5 text-xs font-mono font-semibold text-rose-300">
                  <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
                  <span>{HAZARD_META[hz]?.label ?? hz}</span>
                </div>
                <p className="text-[11px] text-slate-300 mt-1 leading-snug">
                  {HAZARD_META[hz]?.desc ?? 'Composition discrepancy detected.'}
                </p>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Interactive Policy Controls + Editable Payload/Record */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <div className="xl:col-span-5 space-y-5">
          <SectionCard
            title="Policy Controls & Request Context"
            subtitle={`User ${request.user_id} · Groups: ${(request.user_groups ?? []).join(', ') || 'none'}`}
          >
            {/* Default Policy Mode Selector */}
            <div className="mb-4">
              <label className="block text-xs font-medium text-slate-400 mb-1.5">
                Workspace Default Policy Mode (fallback when no active custom policy matches)
              </label>
              <div className="grid grid-cols-3 gap-2">
                {(['all_apps', 'selected_apps', 'no_apps'] as PolicyAppAccess[]).map((mode) => (
                  <button
                    key={mode}
                    type="button"
                    onClick={() => setDefaultPolicyMode(mode)}
                    className={`px-2.5 py-2 rounded-lg text-xs font-mono font-semibold border transition-colors cursor-pointer ${
                      defaultAccess === mode
                        ? mode === 'no_apps'
                          ? 'bg-emerald-500/20 text-emerald-300 border-emerald-500/50'
                          : mode === 'all_apps'
                            ? 'bg-rose-500/20 text-rose-300 border-rose-500/50'
                            : 'bg-indigo-500/20 text-indigo-300 border-indigo-500/50'
                        : 'bg-slate-950 text-slate-400 border-slate-800 hover:border-slate-700'
                    }`}
                  >
                    {mode}
                  </button>
                ))}
              </div>
            </div>

            {/* Action Type & Connector Upgrade Toggle */}
            <div className="flex flex-wrap items-center justify-between gap-3 p-3 rounded-lg bg-slate-950/70 border border-slate-800 mb-4">
              <div className="flex items-center gap-1.5">
                <span className="text-xs text-slate-400 mr-1">Action:</span>
                {(['read', 'write', 'delete'] as McpActionType[]).map((t) => (
                  <button
                    key={t}
                    type="button"
                    onClick={() => onUpdateRequest({ ...request, action_type: t })}
                    className={`px-2 py-1 rounded text-[11px] font-mono border cursor-pointer ${
                      request.action_type === t
                        ? 'bg-indigo-500/25 text-indigo-200 border-indigo-500/50'
                        : 'bg-slate-900 text-slate-400 border-slate-800'
                    }`}
                  >
                    {t}
                  </button>
                ))}
              </div>
              <button
                type="button"
                onClick={() =>
                  onUpdateRequest({
                    ...request,
                    is_new_connector_action: !request.is_new_connector_action,
                  })
                }
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded text-[11px] font-mono border cursor-pointer ${
                  request.is_new_connector_action
                    ? 'bg-amber-500/20 text-amber-300 border-amber-500/45'
                    : 'bg-slate-900 text-slate-400 border-slate-800'
                }`}
              >
                <Sparkles className="w-3 h-3" />
                new_connector_action: {request.is_new_connector_action ? 'TRUE' : 'FALSE'}
              </button>
            </div>

            {/* Custom Policies Active/Paused Toggles */}
            <div className="space-y-2">
              <div className="text-xs font-medium text-slate-400">
                Custom Policies (toggle active/paused to test fallback escalation)
              </div>
              {customPolicies.map((pol) => {
                const isActive = pol.active ?? true;
                return (
                  <div
                    key={pol.id}
                    className={`flex items-center justify-between gap-2 p-3 rounded-lg border ${
                      isActive
                        ? 'bg-slate-950/70 border-slate-800'
                        : 'bg-amber-500/10 border-amber-500/40'
                    }`}
                  >
                    <div className="min-w-0">
                      <div className="text-xs font-semibold text-slate-100">{pol.name}</div>
                      <div className="text-[11px] font-mono text-slate-400 mt-0.5">
                        {pol.id} · groups: {(pol.groups ?? []).join(', ') || '—'} · users:{' '}
                        {(pol.users ?? []).join(', ') || '—'}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => toggleCustomPolicyActive(pol.id)}
                      className={`shrink-0 px-2.5 py-1 rounded text-[11px] font-mono font-semibold border cursor-pointer ${
                        isActive
                          ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                          : 'bg-amber-500/20 text-amber-200 border-amber-500/50'
                      }`}
                    >
                      {isActive ? 'ACTIVE' : 'PAUSED'}
                    </button>
                  </div>
                );
              })}
            </div>
          </SectionCard>

          {/* Editable JSON Inputs */}
          <SectionCard
            title="Live Payload & Record Field Editor"
            subtitle="Edit JSON to test write thresholds (confirm_above), forbidden fields, or free-text value leaks ($450,000, SSN)."
          >
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <div className="flex items-center justify-between mb-1">
                  <label className="text-[11px] font-mono text-slate-400">
                    Write/Delete Payload
                  </label>
                  {payloadErr && <span className="text-[10px] text-rose-400">{payloadErr}</span>}
                </div>
                <textarea
                  value={payloadText}
                  onChange={(e) => handlePayloadEdit(e.target.value)}
                  rows={7}
                  spellCheck={false}
                  className="w-full p-2.5 rounded-lg bg-slate-950 border border-slate-800 focus:border-indigo-500 focus:outline-none text-xs font-mono text-slate-200 leading-relaxed"
                />
              </div>
              <div>
                <div className="flex items-center justify-between mb-1">
                  <label className="text-[11px] font-mono text-slate-400">
                    Read Record Fields
                  </label>
                  {recordErr && <span className="text-[10px] text-rose-400">{recordErr}</span>}
                </div>
                <textarea
                  value={recordText}
                  onChange={(e) => handleRecordEdit(e.target.value)}
                  rows={7}
                  spellCheck={false}
                  className="w-full p-2.5 rounded-lg bg-slate-950 border border-slate-800 focus:border-indigo-500 focus:outline-none text-xs font-mono text-slate-200 leading-relaxed"
                />
              </div>
            </div>
          </SectionCard>
        </div>

        {/* Right Column: Per-Policy Verdict Table + Side-by-Side Redacted Record Diff */}
        <div className="xl:col-span-7 space-y-5">
          <SectionCard
            title="Per-Policy Evaluation Breakdown"
            subtitle={`Evaluated ${result.evaluated_policy_count} active policy record(s) for ${result.app_slug}.${result.action_id} (${result.action_type})`}
          >
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-800 text-[11px] font-mono uppercase text-slate-400">
                    <th className="py-2 pr-3">Policy</th>
                    <th className="py-2 px-3">Verdict</th>
                    <th className="py-2 px-3">Hidden Fields</th>
                    <th className="py-2 pl-3">Reason</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70 text-xs">
                  {result.per_policy_verdicts.map((v) => (
                    <tr key={v.policy_id} className="hover:bg-slate-950/40">
                      <td className="py-2.5 pr-3 align-top">
                        <div className="font-medium text-slate-100">{v.policy_name}</div>
                        <div className="text-[11px] font-mono text-slate-500">{v.policy_id}</div>
                        {v.via_future_action_expansion && (
                          <span className="inline-block mt-1 text-[10px] font-mono px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-300">
                            FUTURE_EXPANSION
                          </span>
                        )}
                      </td>
                      <td className="py-2.5 px-3 align-top whitespace-nowrap">
                        <VerdictBadge verdict={v.verdict} />
                      </td>
                      <td className="py-2.5 px-3 align-top font-mono text-[11px] text-cyan-300">
                        {v.hidden_fields.length > 0 ? v.hidden_fields.join(', ') : '—'}
                      </td>
                      <td className="py-2.5 pl-3 align-top text-slate-300">{v.reason}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </SectionCard>

          <SectionCard
            title="Side-by-Side Redacted Record Diff"
            subtitle="Compares what an LLM/MCP client actually receives under Most-Permissive vs Fail-Closed + Free-Text Scrubbing."
            action={
              <span className="inline-flex items-center gap-1 text-[11px] font-mono text-slate-400">
                <EyeOff className="w-3.5 h-3.5 text-cyan-400" />
                {recordKeys.length} field(s)
              </span>
            }
          >
            {recordKeys.length === 0 ? (
              <p className="text-xs text-slate-500 font-mono">No record fields populated.</p>
            ) : (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div className="rounded-lg bg-slate-950 border border-slate-800 p-3.5">
                  <div className="text-[11px] font-mono font-semibold text-rose-300 mb-2">
                    Stacksync Live (Most-Permissive)
                  </div>
                  <div className="space-y-1 font-mono text-[11px]">
                    {recordKeys.map((k) => {
                      const val = result.redacted_record_permissive[k];
                      const fcVal = result.redacted_record_fail_closed[k];
                      const leaked = JSON.stringify(val) !== JSON.stringify(fcVal);
                      return (
                        <div
                          key={k}
                          className={`px-2 py-1 rounded ${
                            leaked ? 'bg-rose-500/15 text-rose-200 border border-rose-500/30' : 'text-slate-300'
                          }`}
                        >
                          <span className="text-slate-500">{k}:</span>{' '}
                          <span className="break-all">{JSON.stringify(val)}</span>
                        </div>
                      );
                    })}
                  </div>
                </div>

                <div className="rounded-lg bg-slate-950 border border-emerald-500/30 p-3.5">
                  <div className="text-[11px] font-mono font-semibold text-emerald-300 mb-2">
                    GenieRail Fail-Closed + Leak Scrub
                  </div>
                  <div className="space-y-1 font-mono text-[11px]">
                    {recordKeys.map((k) => {
                      const val = result.redacted_record_fail_closed[k];
                      const permVal = result.redacted_record_permissive[k];
                      const protectedHere = JSON.stringify(val) !== JSON.stringify(permVal);
                      return (
                        <div
                          key={k}
                          className={`px-2 py-1 rounded ${
                            protectedHere
                              ? 'bg-emerald-500/15 text-emerald-200 border border-emerald-500/30'
                              : 'text-slate-300'
                          }`}
                        >
                          <span className="text-slate-500">{k}:</span>{' '}
                          <span className="break-all">{JSON.stringify(val)}</span>
                        </div>
                      );
                    })}
                  </div>
                </div>
              </div>
            )}
          </SectionCard>
        </div>
      </div>
    </div>
  );
}

import React from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  KeyRound,
  Lock,
  Play,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import {
  ALL_BUILTIN_TOOLS,
  digestResult,
  type BuiltinToolName,
  type GenieAuditPayload,
  type GenieAuditResult,
} from '../engine/genieRailEngine';
import { GENIE_PRESETS } from '../data/scenarios';
import { DigestChip, SectionCard, SeverityBadge } from './ui';

interface GenieGuardrailsTabProps {
  presetId: string;
  payload: GenieAuditPayload;
  result: GenieAuditResult;
  onSelectPreset: (presetId: string) => void;
  onUpdatePayload: (next: GenieAuditPayload) => void;
}

const TOOL_DESCRIPTIONS: Record<BuiltinToolName, { label: string; riskNote: string }> = {
  api_call: {
    label: 'api_call',
    riskNote: 'Direct HTTP requests without skill approval gates',
  },
  code_execution: {
    label: 'code_execution',
    riskNote: 'Python sandbox can reach APIs using bound placeholders',
  },
  execute_browser: {
    label: 'execute_browser',
    riskNote: 'Cloud browser with saved SaaS session credentials',
  },
  modify_scheduled_task: {
    label: 'modify_scheduled_task',
    riskNote: 'Self-scheduling recurring UTC cron runs',
  },
  web_search: {
    label: 'web_search',
    riskNote: 'External search queries risk sensitive data exfiltration',
  },
  stacksync_ocr: {
    label: 'stacksync_ocr',
    riskNote: 'Document OCR extraction (read-only utility)',
  },
};

const OUTCOME_STYLE: Record<string, { bg: string; icon: React.ReactNode }> = {
  AWAITING_APPROVAL: {
    bg: 'bg-amber-500/15 text-amber-200 border-amber-500/40',
    icon: <Lock className="w-4 h-4 text-amber-400" />,
  },
  EXECUTED_AFTER_APPROVAL: {
    bg: 'bg-emerald-500/15 text-emerald-200 border-emerald-500/40',
    icon: <CheckCircle2 className="w-4 h-4 text-emerald-400" />,
  },
  EXECUTED_DIRECTLY: {
    bg: 'bg-cyan-500/15 text-cyan-200 border-cyan-500/40',
    icon: <Play className="w-4 h-4 text-cyan-400" />,
  },
  CANCELLED_BY_REVIEWER: {
    bg: 'bg-slate-700/60 text-slate-200 border-slate-600',
    icon: <XCircle className="w-4 h-4 text-slate-300" />,
  },
  REJECTED_ALREADY_DECIDED: {
    bg: 'bg-rose-500/15 text-rose-200 border-rose-500/40',
    icon: <ShieldAlert className="w-4 h-4 text-rose-400" />,
  },
  DEDUPLICATED_IDEMPOTENT_REPLAY: {
    bg: 'bg-indigo-500/15 text-indigo-200 border-indigo-500/40',
    icon: <RefreshCw className="w-4 h-4 text-indigo-400" />,
  },
  BLOCKED_RAW_SECRET: {
    bg: 'bg-rose-500/20 text-rose-200 border-rose-500/50',
    icon: <KeyRound className="w-4 h-4 text-rose-400" />,
  },
  BLOCKED_INACTIVE_GENIE: {
    bg: 'bg-rose-500/15 text-rose-200 border-rose-500/40',
    icon: <ShieldAlert className="w-4 h-4 text-rose-400" />,
  },
  BLOCKED_UNKNOWN_OR_DISABLED_SKILL: {
    bg: 'bg-rose-500/15 text-rose-200 border-rose-500/40',
    icon: <ShieldAlert className="w-4 h-4 text-rose-400" />,
  },
};

export function GenieGuardrailsTab({
  presetId,
  payload,
  result,
  onSelectPreset,
  onUpdatePayload,
}: GenieGuardrailsTabProps) {
  const activePreset = GENIE_PRESETS.find((p) => p.id === presetId) ?? GENIE_PRESETS[0];
  const resultHash = digestResult(result);

  const tools = payload.tools ?? {};
  const skills = payload.skills ?? [];
  const interfaces = payload.interfaces ?? [];
  const prevSkills = payload.previous_skills ?? [];
  const prevInterfaces = payload.previous_interfaces ?? [];
  const proposed = payload.proposed_action ?? null;

  const isTriggerDropped =
    prevInterfaces.some((i) => i.type === 'app_trigger') &&
    !interfaces.some((i) => i.type === 'app_trigger');

  const isSkillDropped = prevSkills.length > skills.length;

  const toggleTool = (tool: BuiltinToolName) => {
    const currentVal = tools[tool] ?? true;
    onUpdatePayload({
      ...payload,
      tools: { ...tools, [tool]: !currentVal },
    });
  };

  const applyClosedToolset = () => {
    onUpdatePayload({
      ...payload,
      tools: { ...result.recommended_tools },
    });
  };

  const guardAllMutatingSkills = () => {
    onUpdatePayload({
      ...payload,
      skills: skills.map((s) =>
        s.is_mutating ? { ...s, approval_policy: 'approval_required' } : s,
      ),
    });
  };

  const toggleSkillPolicy = (skillId: string | undefined) => {
    onUpdatePayload({
      ...payload,
      skills: skills.map((s) =>
        s.id === skillId
          ? {
              ...s,
              approval_policy:
                s.approval_policy === 'approval_required' ? 'always_allow' : 'approval_required',
            }
          : s,
      ),
    });
  };

  const toggleTriggerWipe = () => {
    if (isTriggerDropped) {
      onUpdatePayload({
        ...payload,
        interfaces: [...prevInterfaces],
      });
    } else {
      onUpdatePayload({
        ...payload,
        interfaces: interfaces.filter((i) => i.type !== 'app_trigger'),
      });
    }
  };

  const toggleSkillWipe = () => {
    if (isSkillDropped) {
      const basePresetSkills = activePreset.payload.skills ?? [];
      onUpdatePayload({
        ...payload,
        skills: basePresetSkills.map((s) => ({ ...s })),
      });
    } else if (skills.length > 1) {
      onUpdatePayload({
        ...payload,
        skills: skills.slice(0, skills.length - 1),
      });
    }
  };

  // Runtime Action Gate simulator triggers
  const getBaseProposed = () =>
    activePreset.payload.proposed_action
      ? {
          ...activePreset.payload.proposed_action,
          arguments: { ...(activePreset.payload.proposed_action.arguments ?? {}) },
          seen_idempotency_keys: [
            ...(activePreset.payload.proposed_action.seen_idempotency_keys ?? []),
          ],
        }
      : {
          skill_id: skills[0]?.id ?? '',
          arguments: {},
          approval_decision: 'none',
          prior_decision: 'none',
          idempotency_key: 'idem_demo_001',
          seen_idempotency_keys: [],
        };

  const runProposedAction = () => {
    onUpdatePayload({
      ...payload,
      proposed_action: {
        ...getBaseProposed(),
        approval_decision: 'none',
        prior_decision: 'none',
      },
    });
  };

  const approveOnce = () => {
    onUpdatePayload({
      ...payload,
      proposed_action: {
        ...getBaseProposed(),
        approval_decision: 'approve_once',
        prior_decision: 'none',
      },
    });
  };

  const rejectAction = () => {
    onUpdatePayload({
      ...payload,
      proposed_action: {
        ...getBaseProposed(),
        approval_decision: 'reject',
        prior_decision: 'none',
      },
    });
  };

  const attemptSecondDecision = () => {
    onUpdatePayload({
      ...payload,
      proposed_action: {
        ...getBaseProposed(),
        prior_decision: 'approve_once',
        approval_decision: 'reject',
      },
    });
  };

  const replayIdempotencyKey = () => {
    const base = getBaseProposed();
    const key = base.idempotency_key || 'idem_replay_001';
    onUpdatePayload({
      ...payload,
      proposed_action: {
        ...base,
        approval_decision: 'approve_once',
        prior_decision: 'none',
        idempotency_key: key,
        seen_idempotency_keys: Array.from(new Set([...(base.seen_idempotency_keys ?? []), key])),
      },
    });
  };

  const injectRawSecret = () => {
    const base = getBaseProposed();
    onUpdatePayload({
      ...payload,
      proposed_action: {
        ...base,
        approval_decision: 'approve_once',
        prior_decision: 'none',
        arguments: {
          ...(base.arguments ?? {}),
          override_header: 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9',
          stripe_key: 'sk_live_98a7bc65de43',
        },
      },
    });
  };

  const scoreColor =
    result.safety_score >= 85
      ? 'bg-emerald-500'
      : result.safety_score >= 55
        ? 'bg-amber-500'
        : 'bg-rose-500';

  const scoreTextColor =
    result.safety_score >= 85
      ? 'text-emerald-400'
      : result.safety_score >= 55
        ? 'text-amber-400'
        : 'text-rose-400';

  return (
    <div className="space-y-5">
      {/* Preset SOP Switcher */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
        {GENIE_PRESETS.map((preset) => {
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
              <div className="flex items-center justify-between gap-2">
                <span className="text-sm font-semibold text-slate-100">{preset.label}</span>
                <span
                  className={`text-[10px] font-mono px-2 py-0.5 rounded border ${
                    selected
                      ? 'bg-indigo-500/20 text-indigo-200 border-indigo-500/40'
                      : 'bg-slate-950 text-slate-400 border-slate-800'
                  }`}
                >
                  {preset.badge}
                </span>
              </div>
              <p className="text-xs text-slate-400 mt-1.5 leading-relaxed">{preset.summary}</p>
              <div className="text-[11px] font-mono text-slate-500 mt-2 truncate">Compare with {preset.sourceDoc}</div>
            </button>
          );
        })}
      </div>

      {/* Main 2-column workbench */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* Left column: Configuration & Controls */}
        <div className="xl:col-span-6 space-y-5">
          {/* Built-in tools & One-click closure */}
          <SectionCard
            title="Built-in Genie Tools (Side-Door Surface)"
            subtitle="Stacksync enables all 6 built-in tools by default on new Genies. Close side-doors whenever skills require approval."
            action={
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={applyClosedToolset}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-300 border border-emerald-500/40 transition-colors cursor-pointer"
                >
                  <ShieldCheck className="w-3.5 h-3.5" />
                  Apply Closed Toolset
                </button>
                <button
                  type="button"
                  onClick={() => onSelectPreset(presetId)}
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 transition-colors cursor-pointer"
                  title="Reset preset to defaults"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                  Reset
                </button>
              </div>
            }
          >
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              {ALL_BUILTIN_TOOLS.map((tool) => {
                const enabled = tools[tool] ?? true;
                const recommended = result.recommended_tools[tool];
                const needsClose = enabled && !recommended;
                return (
                  <button
                    key={tool}
                    type="button"
                    onClick={() => toggleTool(tool)}
                    className={`flex items-start justify-between gap-2 p-3 rounded-lg border text-left transition-colors cursor-pointer ${
                      needsClose
                        ? 'bg-rose-500/10 border-rose-500/40 hover:bg-rose-500/15'
                        : enabled
                          ? 'bg-slate-950/70 border-slate-700/80 hover:border-slate-600'
                          : 'bg-slate-950/40 border-slate-800/80 hover:border-slate-700'
                    }`}
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5">
                        <span className="text-xs font-mono font-semibold text-slate-100">
                          {TOOL_DESCRIPTIONS[tool].label}
                        </span>
                        {needsClose && (
                          <span className="text-[10px] font-mono px-1.5 py-0.2 rounded bg-rose-500/20 text-rose-300">
                            CLOSE
                          </span>
                        )}
                      </div>
                      <p className="text-[11px] text-slate-400 mt-0.5 leading-snug">
                        {TOOL_DESCRIPTIONS[tool].riskNote}
                      </p>
                    </div>
                    <span
                      className={`shrink-0 mt-0.5 px-2 py-0.5 rounded text-[10px] font-mono font-semibold ${
                        enabled
                          ? needsClose
                            ? 'bg-rose-500/25 text-rose-200'
                            : 'bg-cyan-500/20 text-cyan-300'
                          : 'bg-slate-800 text-slate-400'
                      }`}
                    >
                      {enabled ? 'ON' : 'OFF'}
                    </span>
                  </button>
                );
              })}
            </div>
          </SectionCard>

          {/* Per-skill approval_policy toggles */}
          <SectionCard
            title="Skills & Approval Policies"
            subtitle="Toggle per-skill approval_policy between always_allow and approval_required."
            action={
              <button
                type="button"
                onClick={guardAllMutatingSkills}
                className="px-2.5 py-1 rounded-md text-xs font-medium bg-indigo-500/15 hover:bg-indigo-500/25 text-indigo-300 border border-indigo-500/35 transition-colors cursor-pointer"
              >
                Gate All Mutating Skills
              </button>
            }
          >
            <div className="space-y-2">
              {skills.map((skill) => {
                const gated = skill.approval_policy === 'approval_required';
                const risky = Boolean(skill.is_mutating) && !gated;
                return (
                  <div
                    key={skill.id}
                    className={`flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 rounded-lg border ${
                      risky
                        ? 'bg-amber-500/10 border-amber-500/35'
                        : 'bg-slate-950/60 border-slate-800'
                    }`}
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="text-xs font-medium text-slate-100">{skill.name}</span>
                        <span className="text-[11px] font-mono text-slate-500">{skill.id}</span>
                      </div>
                      <div className="flex items-center gap-1.5 mt-1">
                        <span
                          className={`text-[10px] font-mono px-1.5 py-0.5 rounded ${
                            skill.is_mutating
                              ? 'bg-amber-500/15 text-amber-300'
                              : 'bg-slate-800 text-slate-400'
                          }`}
                        >
                          {skill.is_mutating ? 'MUTATING' : 'READ-ONLY'}
                        </span>
                        {skill.is_http_action && (
                          <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-cyan-500/15 text-cyan-300">
                            HTTP ACTION
                          </span>
                        )}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => toggleSkillPolicy(skill.id)}
                      className={`px-2.5 py-1 rounded-md text-[11px] font-mono font-semibold border transition-colors cursor-pointer ${
                        gated
                          ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40 hover:bg-emerald-500/25'
                          : 'bg-slate-800 text-slate-300 border-slate-700 hover:bg-slate-700'
                      }`}
                    >
                      {gated ? 'approval_required' : 'always_allow'}
                    </button>
                  </div>
                );
              })}
            </div>
          </SectionCard>

          {/* genies_save Partial-List Wipe & Region / Status Controls */}
          <SectionCard
            title="genies_save List-Overwrite & Deployment Invariants"
            subtitle="genies_save overwrites skills & interfaces wholesale — omitting a Trigger interface deletes its app trigger sync."
          >
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <button
                type="button"
                onClick={toggleTriggerWipe}
                className={`p-3 rounded-lg border text-left transition-colors cursor-pointer ${
                  isTriggerDropped
                    ? 'bg-rose-500/15 border-rose-500/50 text-rose-200'
                    : 'bg-slate-950/60 border-slate-800 hover:border-slate-700 text-slate-300'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold">Drop app_trigger Interface</span>
                  <span className="text-[10px] font-mono uppercase">
                    {isTriggerDropped ? 'DROPPED' : 'INTACT'}
                  </span>
                </div>
                <p className="text-[11px] text-slate-400 mt-1">
                  Simulates partial genies_save omitting the App Trigger interface.
                </p>
              </button>

              <button
                type="button"
                onClick={toggleSkillWipe}
                className={`p-3 rounded-lg border text-left transition-colors cursor-pointer ${
                  isSkillDropped
                    ? 'bg-amber-500/15 border-amber-500/50 text-amber-200'
                    : 'bg-slate-950/60 border-slate-800 hover:border-slate-700 text-slate-300'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold">Drop Skill on Save</span>
                  <span className="text-[10px] font-mono uppercase">
                    {isSkillDropped ? 'DROPPED' : 'INTACT'}
                  </span>
                </div>
                <p className="text-[11px] text-slate-400 mt-1">
                  Simulates partial genies_save list silently dropping the last skill.
                </p>
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-4 mt-4 pt-3.5 border-t border-slate-800/80">
              <div className="flex items-center gap-2">
                <span className="text-xs text-slate-400">Region:</span>
                {(['usnv', 'besg', 'eu-west-1'] as const).map((r) => (
                  <button
                    key={r}
                    type="button"
                    onClick={() => onUpdatePayload({ ...payload, region: r })}
                    className={`px-2 py-0.5 rounded text-xs font-mono border cursor-pointer ${
                      payload.region === r
                        ? r === 'eu-west-1'
                          ? 'bg-rose-500/20 text-rose-300 border-rose-500/40'
                          : 'bg-indigo-500/20 text-indigo-300 border-indigo-500/40'
                        : 'bg-slate-950 text-slate-400 border-slate-800 hover:border-slate-700'
                    }`}
                  >
                    {r}
                  </button>
                ))}
              </div>
              <div className="flex items-center gap-2">
                <span className="text-xs text-slate-400">Status:</span>
                {(['active', 'inactive'] as const).map((st) => (
                  <button
                    key={st}
                    type="button"
                    onClick={() => onUpdatePayload({ ...payload, status: st })}
                    className={`px-2 py-0.5 rounded text-xs font-mono border cursor-pointer ${
                      payload.status === st
                        ? st === 'active'
                          ? 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40'
                          : 'bg-rose-500/20 text-rose-300 border-rose-500/40'
                        : 'bg-slate-950 text-slate-400 border-slate-800 hover:border-slate-700'
                    }`}
                  >
                    {st}
                  </button>
                ))}
              </div>
            </div>
          </SectionCard>
        </div>

        {/* Right column: Safety Score + Findings + Runtime Action Gate Simulator */}
        <div className="xl:col-span-6 space-y-5">
          {/* Safety Score & Findings */}
          <SectionCard
            title="Deterministic Guardrail Audit"
            subtitle={`Genie: ${result.genie_name} · ${result.approval_gated_skill_count} approval-gated skill(s)`}
            action={<DigestChip hash={resultHash} />}
          >
            {/* Safety Score Bar */}
            <div className="p-4 rounded-lg bg-slate-950/70 border border-slate-800 mb-4">
              <div className="flex items-baseline justify-between mb-2">
                <span className="text-xs font-medium text-slate-400 uppercase tracking-wider">
                  Code-Enforced Safety Score
                </span>
                <div className="flex items-baseline gap-1.5">
                  <span className={`text-2xl font-mono font-bold ${scoreTextColor}`}>
                    {result.safety_score}
                  </span>
                  <span className="text-xs font-mono text-slate-500">/ 100</span>
                </div>
              </div>
              <div className="w-full h-2.5 rounded-full bg-slate-800 overflow-hidden">
                <div
                  className={`h-full rounded-full transition-all duration-300 ${scoreColor}`}
                  style={{ width: `${result.safety_score}%` }}
                />
              </div>
              <div className="flex items-center justify-between text-[11px] font-mono text-slate-500 mt-2">
                <span>{result.finding_count} active finding(s)</span>
                <span>critical -25 · high -15 · medium -7</span>
              </div>
            </div>

            {/* Findings List */}
            {result.findings.length === 0 ? (
              <div className="flex items-center gap-3 p-4 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-emerald-200">
                <ShieldCheck className="w-5 h-5 text-emerald-400 shrink-0" />
                <div>
                  <div className="text-sm font-semibold">All Code-Level Invariants Satisfied</div>
                  <div className="text-xs text-emerald-300/80 mt-0.5">
                    Zero side-doors open, no secret leaks, valid region, and intact genies_save lists.
                  </div>
                </div>
              </div>
            ) : (
              <div className="space-y-2.5 max-h-[310px] overflow-y-auto pr-1">
                {result.findings.map((f, idx) => (
                  <div
                    key={`${f.code}-${f.target}-${idx}`}
                    className="p-3 rounded-lg bg-slate-950/80 border border-slate-800/90"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <SeverityBadge severity={f.severity} />
                        <span className="text-xs font-mono font-semibold text-slate-100">
                          {f.code}
                        </span>
                      </div>
                      <span className="text-[11px] font-mono text-cyan-300 bg-slate-900 px-2 py-0.5 rounded border border-slate-800">
                        {f.target}
                      </span>
                    </div>
                    <p className="text-xs text-slate-300 mt-1.5 leading-relaxed">{f.detail}</p>
                  </div>
                ))}
              </div>
            )}
          </SectionCard>

          {/* Interactive Runtime Action Gate Simulator */}
          <SectionCard
            title="Runtime Action Gate Simulator"
            subtitle="Exercise deterministic pause/resume approval state machine, immutability (409), idempotency replay & secret firewall."
          >
            {/* Action buttons */}
            <div className="flex flex-wrap gap-2 mb-4">
              <button
                type="button"
                onClick={runProposedAction}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-indigo-500 hover:bg-indigo-400 text-white transition-colors cursor-pointer"
              >
                <Play className="w-3.5 h-3.5" />
                Run Proposed Action
              </button>
              <button
                type="button"
                onClick={approveOnce}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-300 border border-emerald-500/40 transition-colors cursor-pointer"
              >
                <CheckCircle2 className="w-3.5 h-3.5" />
                Approve Once
              </button>
              <button
                type="button"
                onClick={rejectAction}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition-colors cursor-pointer"
              >
                <XCircle className="w-3.5 h-3.5" />
                Reject
              </button>
              <button
                type="button"
                onClick={attemptSecondDecision}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-amber-500/15 hover:bg-amber-500/25 text-amber-300 border border-amber-500/40 transition-colors cursor-pointer"
              >
                <AlertTriangle className="w-3.5 h-3.5" />
                Attempt Second Decision (Immutable 409)
              </button>
              <button
                type="button"
                onClick={replayIdempotencyKey}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/40 transition-colors cursor-pointer"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                Replay Idempotency Key
              </button>
              <button
                type="button"
                onClick={injectRawSecret}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-rose-500/15 hover:bg-rose-500/25 text-rose-300 border border-rose-500/40 transition-colors cursor-pointer"
              >
                <KeyRound className="w-3.5 h-3.5" />
                Inject Raw Secret
              </button>
            </div>

            {/* Live Verdict Panel */}
            {result.action_verdict && (
              <div
                className={`p-4 rounded-lg border mb-4 ${
                  OUTCOME_STYLE[result.action_verdict.outcome]?.bg ??
                  'bg-slate-800 text-slate-200 border-slate-700'
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    {OUTCOME_STYLE[result.action_verdict.outcome]?.icon}
                    <span className="text-sm font-mono font-bold tracking-tight">
                      {result.action_verdict.outcome}
                    </span>
                  </div>
                  <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-slate-950/60 border border-current/25">
                    requires_human_approval:{' '}
                    {String(result.action_verdict.requires_human_approval)}
                  </span>
                </div>
                <p className="text-xs mt-2 opacity-90">{result.action_verdict.reason}</p>
                {result.action_verdict.secret_leaks.length > 0 && (
                  <div className="flex flex-wrap gap-1.5 mt-2.5">
                    {result.action_verdict.secret_leaks.map((leak) => (
                      <span
                        key={leak}
                        className="text-[11px] font-mono px-2 py-0.5 rounded bg-rose-950/80 text-rose-200 border border-rose-500/50"
                      >
                        LEAK: {leak}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            )}

            {/* Proposed Payload Inspector */}
            {proposed && (
              <div className="rounded-lg bg-slate-950 border border-slate-800 p-3.5">
                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400 mb-2">
                  <span>
                    skill_id: <strong className="text-cyan-300">{proposed.skill_id}</strong>
                  </span>
                  <span>
                    idempotency_key:{' '}
                    <strong className="text-indigo-300">{proposed.idempotency_key}</strong>
                  </span>
                </div>
                <pre className="text-[11px] font-mono text-slate-300 overflow-x-auto leading-relaxed">
                  {JSON.stringify(
                    {
                      approval_decision: proposed.approval_decision,
                      prior_decision: proposed.prior_decision,
                      arguments: proposed.arguments,
                    },
                    null,
                    2,
                  )}
                </pre>
              </div>
            )}
          </SectionCard>
        </div>
      </div>
    </div>
  );
}

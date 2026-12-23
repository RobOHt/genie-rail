import { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  CheckCircle2,
  GitBranch,
  ListChecks,
  Radar,
  RefreshCw,
  Shield,
  ShieldAlert,
  Terminal,
} from 'lucide-react';
import {
  auditGenieConfig,
  auditOpenapiAndRegistries,
  digestResult,
  dispatchEvalCase,
  evaluateMcpPolicies,
  normalizeEvalBundle,
  triageSyncIssue,
  type GenieAuditPayload,
  type LiveAuditSnapshot,
  type McpPolicyEvalRequest,
  type SyncIssueInput,
} from './engine/genieRailEngine';
import rawLiveAuditData from './data/liveAuditData.json';
import rawEvalCases from './data/evalCases.json';
import { GENIE_PRESETS, MCP_PRESETS, SYNC_PRESETS } from './data/scenarios';
import { FieldRulesTab } from './components/FieldRulesTab';
import { GenieGuardrailsTab } from './components/GenieGuardrailsTab';
import { McpPolicyTab } from './components/McpPolicyTab';
import { SyncTriageTab } from './components/SyncTriageTab';
import { LiveAuditTab } from './components/LiveAuditTab';
import { ParityEvalsTab } from './components/ParityEvalsTab';

const TAB_IDS = ['genie', 'fields', 'mcp', 'sync', 'audit', 'evals'] as const;
type TabId = (typeof TAB_IDS)[number];

/** ?view=fields opens that tab directly, so a link can point at one view. */
function tabFromUrl(): TabId {
  const view = new URLSearchParams(window.location.search).get('view');
  return TAB_IDS.find((id) => id === view) ?? 'genie';
}

const liveAuditData = rawLiveAuditData as unknown as LiveAuditSnapshot;
const evalBundle = normalizeEvalBundle(rawEvalCases);
const evalCases = evalBundle.cases;

function clone<T>(val: T): T {
  return structuredClone(val);
}

export function App() {
  const [activeTab, setActiveTab] = useState<TabId>(tabFromUrl);

  useEffect(() => {
    const url = new URL(window.location.href);
    if (activeTab === 'genie') url.searchParams.delete('view');
    else url.searchParams.set('view', activeTab);
    window.history.replaceState(null, '', url);
  }, [activeTab]);

  // Tab 1 state: Genie Guardrails
  const [geniePresetId, setGeniePresetId] = useState(GENIE_PRESETS[0].id);
  const [geniePayload, setGeniePayload] = useState<GenieAuditPayload>(() =>
    clone(GENIE_PRESETS[0].payload),
  );

  // Tab 2 state: MCP Policy X-Ray
  const [mcpPresetId, setMcpPresetId] = useState(MCP_PRESETS[0].id);
  const [mcpRequest, setMcpRequest] = useState<McpPolicyEvalRequest>(() =>
    clone(MCP_PRESETS[0].request),
  );

  // Tab 3 state: Two-Way Sync Rail
  const [syncPresetId, setSyncPresetId] = useState(SYNC_PRESETS[0].id);
  const [syncIssue, setSyncIssue] = useState<SyncIssueInput>(() => clone(SYNC_PRESETS[0].issue));

  // Deterministic live engine evaluations
  const genieResult = useMemo(() => auditGenieConfig(geniePayload), [geniePayload]);
  const mcpResult = useMemo(() => evaluateMcpPolicies(mcpRequest), [mcpRequest]);
  const syncResult = useMemo(() => triageSyncIssue(syncIssue), [syncIssue]);
  const liveAuditResult = useMemo(() => auditOpenapiAndRegistries(liveAuditData), []);
  const liveAuditSha = useMemo(() => digestResult(liveAuditResult), [liveAuditResult]);

  const evalSummary = useMemo(() => {
    let passed = 0;
    let failed = 0;
    for (const c of evalCases) {
      const res = dispatchEvalCase(c, liveAuditData);
      if (c.expected_sha256) {
        if (res.sha256 === c.expected_sha256) passed += 1;
        else failed += 1;
      }
    }
    return { total: evalCases.length, passed, failed };
  }, []);

  const handleSelectGeniePreset = (id: string) => {
    const found = GENIE_PRESETS.find((p) => p.id === id);
    if (!found) return;
    setGeniePresetId(id);
    setGeniePayload(clone(found.payload));
  };

  const handleSelectMcpPreset = (id: string) => {
    const found = MCP_PRESETS.find((p) => p.id === id);
    if (!found) return;
    setMcpPresetId(id);
    setMcpRequest(clone(found.request));
  };

  const handleSelectSyncPreset = (id: string) => {
    const found = SYNC_PRESETS.find((p) => p.id === id);
    if (!found) return;
    setSyncPresetId(id);
    setSyncIssue(clone(found.issue));
  };

  const tabs: Array<{ id: TabId; label: string; badge?: string; icon: typeof Shield }> = [
    {
      id: 'genie',
      label: 'Genie Guardrails',
      badge: `${genieResult.finding_count} findings`,
      icon: Shield,
    },
    {
      id: 'fields',
      label: 'Field Rules',
      icon: ListChecks,
    },
    {
      id: 'mcp',
      label: 'MCP Policy X-Ray',
      badge: mcpResult.hazards.length > 0 ? `${mcpResult.hazards.length} hazard` : 'clean',
      icon: ShieldAlert,
    },
    {
      id: 'sync',
      label: 'Two-Way Sync Rail',
      badge: syncResult.auto_retry_eligible ? 'auto-retry' : 'manual',
      icon: RefreshCw,
    },
    {
      id: 'audit',
      label: 'Live Audit & Patches',
      badge: `${liveAuditResult.total_operations} ops`,
      icon: Radar,
    },
    {
      id: 'evals',
      label: 'Parity Evals & Stack',
      badge: evalSummary.total > 0 ? `${evalSummary.passed}/${evalSummary.total}` : 'ready',
      icon: Terminal,
    },
  ];

  const provenanceBadges = [
    'stacksync-workflows-cdk@65b6621',
    'workflows-cdk@180cf7c',
    'skills@a8ee793',
    `${liveAuditResult.total_operations} OpenAPI 3.1 ops`,
  ];

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      {/* Top Header */}
      <header className="border-b border-slate-800/90 bg-slate-950/95 backdrop-blur sticky top-0 z-30">
        <div className="max-w-[1520px] mx-auto px-4 sm:px-6 lg:px-8 py-4">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center gap-3">
              <div className="w-9 h-9 rounded-lg bg-gradient-to-br from-indigo-500 to-cyan-500 flex items-center justify-center shadow-md shadow-indigo-500/20">
                <Shield className="w-5 h-5 text-white" />
              </div>
              <div>
                <div className="flex items-center gap-2.5">
                  <h1 className="text-lg font-bold tracking-tight text-slate-50">GenieRail</h1>
                  <span className="px-2 py-0.5 rounded text-[10px] font-mono font-semibold uppercase tracking-wider bg-indigo-500/15 text-indigo-300 border border-indigo-500/35">
                    Deterministic Parity Workbench
                  </span>
                </div>
                <p className="text-xs text-slate-400">
                  Stacksync Genies, MCP Gateway &amp; Two-Way Sync Verification Workbench
                </p>
              </div>
            </div>

            {/* Repo & Audit Provenance Badges */}
            <div className="flex flex-wrap items-center gap-1.5">
              {provenanceBadges.map((badge) => (
                <span
                  key={badge}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-slate-900 border border-slate-800 text-[11px] font-mono text-slate-300"
                >
                  <GitBranch className="w-3 h-3 text-cyan-400" />
                  {badge}
                </span>
              ))}
            </div>
          </div>

          {/* 5 Interactive Tabs */}
          <nav
            role="tablist"
            aria-label="GenieRail Verification Modules"
            className="flex items-center gap-1.5 mt-4 overflow-x-auto pb-0.5"
          >
            {tabs.map((tab) => {
              const Icon = tab.icon;
              const isActive = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  role="tab"
                  type="button"
                  aria-selected={isActive}
                  aria-controls={`panel-${tab.id}`}
                  id={`tab-${tab.id}`}
                  onClick={() => setActiveTab(tab.id)}
                  className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold whitespace-nowrap border transition-all cursor-pointer ${
                    isActive
                      ? 'bg-indigo-500/15 text-indigo-100 border-indigo-500/50 shadow-sm shadow-indigo-500/10'
                      : 'bg-slate-900/60 text-slate-400 border-slate-800/80 hover:text-slate-200 hover:border-slate-700'
                  }`}
                >
                  <Icon className={`w-3.5 h-3.5 ${isActive ? 'text-indigo-300' : 'text-slate-500'}`} />
                  <span>{tab.label}</span>
                  {tab.badge && (
                    <span
                      className={`px-1.5 py-0.5 rounded text-[10px] font-mono ${
                        isActive
                          ? 'bg-indigo-500/25 text-indigo-200'
                          : 'bg-slate-950 text-slate-500'
                      }`}
                    >
                      {tab.badge}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>
        </div>
      </header>

      {/* Main Content Container */}
      <main className="flex-1 max-w-[1520px] w-full mx-auto px-4 sm:px-6 lg:px-8 py-5 space-y-5">
        {/* Live 4-KPI Telemetry Bar computed directly from the engine */}
        {activeTab !== 'fields' && (
        <section
          aria-label="Live Engine Verification Metrics"
          className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3.5"
        >
          <div className="rounded-xl bg-slate-900/90 border border-slate-800 px-4 py-3.5">
            <div className="flex items-center justify-between text-[11px] font-mono uppercase tracking-wider text-slate-400">
              <span>Genie Guardrail Score</span>
              <Shield className="w-3.5 h-3.5 text-indigo-400" />
            </div>
            <div className="flex items-baseline gap-2 mt-1.5">
              <span
                className={`text-2xl font-mono font-bold ${
                  genieResult.safety_score >= 85
                    ? 'text-emerald-400'
                    : genieResult.safety_score >= 55
                      ? 'text-amber-400'
                      : 'text-rose-400'
                }`}
              >
                {genieResult.safety_score}/100
              </span>
              <span className="text-xs font-mono text-slate-400">
                {genieResult.finding_count} finding(s)
              </span>
            </div>
            <div className="text-[11px] text-slate-500 mt-1 truncate">
              {genieResult.genie_name} · {genieResult.approval_gated_skill_count} gated skill(s)
            </div>
          </div>

          <div className="rounded-xl bg-slate-900/90 border border-slate-800 px-4 py-3.5">
            <div className="flex items-center justify-between text-[11px] font-mono uppercase tracking-wider text-slate-400">
              <span>MCP Policy X-Ray</span>
              <ShieldAlert className="w-3.5 h-3.5 text-amber-400" />
            </div>
            <div className="flex items-baseline gap-2 mt-1.5">
              <span
                className={`text-2xl font-mono font-bold ${
                  mcpResult.hazards.length > 0 ? 'text-rose-400' : 'text-emerald-400'
                }`}
              >
                {mcpResult.hazards.length} Hazard{mcpResult.hazards.length === 1 ? '' : 's'}
              </span>
              <span className="text-xs font-mono text-slate-400">
                {mcpResult.evaluated_policy_count} pol
              </span>
            </div>
            <div className="text-[11px] font-mono text-slate-500 mt-1 truncate">
              live:{mcpResult.stacksync_verdict} vs fail-closed:{mcpResult.fail_closed_verdict}
            </div>
          </div>

          <div className="rounded-xl bg-slate-900/90 border border-slate-800 px-4 py-3.5">
            <div className="flex items-center justify-between text-[11px] font-mono uppercase tracking-wider text-slate-400">
              <span>Live OpenAPI &amp; Registry Audit</span>
              <Activity className="w-3.5 h-3.5 text-cyan-400" />
            </div>
            <div className="flex items-baseline gap-2 mt-1.5">
              <span className="text-2xl font-mono font-bold text-cyan-300">
                {liveAuditResult.region_optional_but_404_count} /{' '}
                {liveAuditResult.post_missing_idempotency_count}
              </span>
              <span className="text-xs font-mono text-slate-400">opt-404 · no-idem</span>
            </div>
            <div className="text-[11px] font-mono text-slate-500 mt-1 truncate">
              {liveAuditResult.slug_conflict_count} slug conflicts · Ask API{' '}
              {liveAuditResult.ask_api_contract_violation ? '500≠503' : 'OK'}
            </div>
          </div>

          <div className="rounded-xl bg-slate-900/90 border border-slate-800 px-4 py-3.5">
            <div className="flex items-center justify-between text-[11px] font-mono uppercase tracking-wider text-slate-400">
              <span>Python ↔ TS Parity Engine</span>
              <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
            </div>
            <div className="flex items-baseline gap-2 mt-1.5">
              <span
                className={`text-2xl font-mono font-bold ${
                  evalSummary.failed > 0 ? 'text-rose-400' : 'text-emerald-400'
                }`}
              >
                {evalSummary.total > 0
                  ? `${evalSummary.passed}/${evalSummary.total}`
                  : '100% Sync'}
              </span>
              <span className="text-xs font-mono text-slate-400">SHA-256</span>
            </div>
            <div className="text-[11px] font-mono text-slate-500 mt-1 truncate" title={liveAuditSha}>
              audit digest: {liveAuditSha.slice(0, 16)}…
            </div>
          </div>
        </section>
        )}

        {/* Active Tab Panel */}
        <div role="tabpanel" id={`panel-${activeTab}`} aria-labelledby={`tab-${activeTab}`}>
          {activeTab === 'genie' && (
            <GenieGuardrailsTab
              presetId={geniePresetId}
              payload={geniePayload}
              result={genieResult}
              onSelectPreset={handleSelectGeniePreset}
              onUpdatePayload={setGeniePayload}
            />
          )}

          {activeTab === 'fields' && <FieldRulesTab />}

          {activeTab === 'mcp' && (
            <McpPolicyTab
              presetId={mcpPresetId}
              request={mcpRequest}
              result={mcpResult}
              onSelectPreset={handleSelectMcpPreset}
              onUpdateRequest={setMcpRequest}
            />
          )}

          {activeTab === 'sync' && (
            <SyncTriageTab
              presetId={syncPresetId}
              issue={syncIssue}
              result={syncResult}
              onSelectPreset={handleSelectSyncPreset}
              onUpdateIssue={setSyncIssue}
            />
          )}

          {activeTab === 'audit' && (
            <LiveAuditTab snapshot={liveAuditData} audit={liveAuditResult} />
          )}

          {activeTab === 'evals' && (
            <ParityEvalsTab
              evalVersion={evalBundle.version ?? '1.0.0'}
              cases={evalCases}
              liveSnapshot={liveAuditData}
            />
          )}
        </div>
      </main>

      {/* Footer */}
      <footer className="border-t border-slate-800/80 py-3.5 px-4 sm:px-6 lg:px-8 text-[11px] font-mono text-slate-500">
        <div className="max-w-[1520px] mx-auto flex flex-wrap items-center justify-between gap-2">
          <span>
            GenieRail · Bit-exact Python 3 / TypeScript deterministic verification workbench
          </span>
          <span>
            Audited {liveAuditData.audited_at ?? '2026-12-22T02:35:00Z'} ·{' '}
            {liveAuditResult.connectors_json_count} connectors /{' '}
            {liveAuditResult.skills_apps_json_count} skills apps
          </span>
        </div>
      </footer>
    </div>
  );
}

export default App;

import { useMemo, useState } from 'react';
import {
  AlertCircle,
  FileCode2,
  GitBranch,
  Link2,
  Search,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import {
  digestResult,
  sanitizeSentryUrl,
  type LiveAuditResult,
  type LiveAuditSnapshot,
  type OpenApiOperation,
} from '../engine/genieRailEngine';
import { UPSTREAM_PATCHES } from '../data/patchesData';
import { CopyButton, DigestChip, MethodBadge, SectionCard, SeverityBadge } from './ui';

interface LiveAuditTabProps {
  snapshot: LiveAuditSnapshot;
  audit: LiveAuditResult;
}

type OpFilter = 'all' | 'region_404' | 'post_no_idem' | 'genie';

const SAMPLE_SENTRY_URLS = [
  {
    label: 'Userinfo + Query + #Fragment',
    url: 'https://ops_admin:s3cr3tPass!@api.netsuite.example.com:8443/v1/orders?api_key=sk_live_9911#access_token=eyJhbGciOiJIUzI1NiJ9',
  },
  {
    label: 'IPv6 + Credentials + Port',
    url: 'https://svc:topsecret@[2001:DB8::1]:9443/internal/sync?token=abc#session=9',
  },
  {
    label: 'Postgres DSN Leak',
    url: 'postgres://stacksync_ro:PgPass2026!@db.usnv.internal:5432/prod_crm?sslmode=require',
  },
  {
    label: 'Protocol-Relative + #Hash',
    url: '//admin:pw@hooks.stacksync.com/callback#oauth_code=xyz123',
  },
  {
    label: 'Relative Path + Fragment',
    url: '/v1/workspaces/ws_1/syncs?secret=1#bearer=abc',
  },
];

function isGenieOperation(op: OpenApiOperation): boolean {
  return (
    op.source === 'openapi-genies.json' ||
    op.path.toLowerCase().includes('genie') ||
    op.tags.some((t) => t.toLowerCase().includes('genie'))
  );
}

export function LiveAuditTab({ snapshot, audit }: LiveAuditTabProps) {
  const [opFilter, setOpFilter] = useState<OpFilter>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [sentryInput, setSentryInput] = useState(SAMPLE_SENTRY_URLS[0].url);
  const [selectedPatchId, setSelectedPatchId] = useState(UPSTREAM_PATCHES[0].id);

  const ops = snapshot.operations ?? [];
  const slugConflicts = snapshot.slug_conflicts ?? [];
  const askProbe = snapshot.live_ask_api_probe ?? {};
  const auditHash = digestResult(audit);

  const region404Set = useMemo(() => new Set(audit.region_optional_but_404_ops), [audit]);
  const postNoIdemSet = useMemo(() => new Set(audit.post_missing_idempotency_ops), [audit]);
  const genieOpsCount = useMemo(() => ops.filter(isGenieOperation).length, [ops]);

  const filteredOps = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return ops.filter((op) => {
      if (opFilter === 'region_404' && !region404Set.has(op.operation_id)) return false;
      if (opFilter === 'post_no_idem' && !postNoIdemSet.has(op.operation_id)) return false;
      if (opFilter === 'genie' && !isGenieOperation(op)) return false;
      if (!q) return true;
      return (
        op.operation_id.toLowerCase().includes(q) ||
        op.path.toLowerCase().includes(q) ||
        op.method.toLowerCase().includes(q) ||
        op.tags.some((t) => t.toLowerCase().includes(q))
      );
    });
  }, [ops, opFilter, searchQuery, region404Set, postNoIdemSet]);

  // Sentry URL live comparison
  const legacyScrub = sentryInput ? sentryInput.split('?')[0] : 'Unknown URL';
  const patchedScrub = sanitizeSentryUrl(sentryInput);
  const legacyLeaked = legacyScrub !== patchedScrub;

  const activePatch =
    UPSTREAM_PATCHES.find((p) => p.id === selectedPatchId) ?? UPSTREAM_PATCHES[0];

  return (
    <div className="space-y-5">
      {/* Live OpenAPI 3.1 Operations Explorer */}
      <SectionCard
        title={`Live Stacksync OpenAPI 3.1 Audit (${audit.total_operations} Operations)`}
        subtitle={`0/${audit.total_operations} operations declare HTTP 429 or 5xx responses · ${audit.region_optional_but_404_count} optional-but-404 region params · ${audit.post_missing_idempotency_count}/${audit.total_post_operations} POST ops missing Idempotency-Key`}
        action={<DigestChip hash={auditHash} label="Audit SHA-256" />}
      >
        {/* Filter chips + search */}
        <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
          <div className="flex flex-wrap gap-2">
            {(
              [
                { id: 'all', label: `All (${ops.length})` },
                {
                  id: 'region_404',
                  label: `Optional-but-404 region (${audit.region_optional_but_404_count})`,
                },
                {
                  id: 'post_no_idem',
                  label: `POST missing Idempotency-Key (${audit.post_missing_idempotency_count})`,
                },
                { id: 'genie', label: `Genie Ops (${genieOpsCount})` },
              ] as const
            ).map((chip) => {
              const active = opFilter === chip.id;
              return (
                <button
                  key={chip.id}
                  type="button"
                  onClick={() => setOpFilter(chip.id)}
                  className={`px-3 py-1.5 rounded-lg text-xs font-mono font-medium border transition-colors cursor-pointer ${
                    active
                      ? 'bg-indigo-500/20 text-indigo-200 border-indigo-500/50'
                      : 'bg-slate-950 text-slate-400 border-slate-800 hover:border-slate-700 hover:text-slate-200'
                  }`}
                >
                  {chip.label}
                </button>
              );
            })}
          </div>

          <div className="relative w-full sm:w-72">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search operation, path, tag..."
              className="w-full pl-8 pr-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 focus:border-indigo-500 focus:outline-none text-xs font-mono text-slate-100 placeholder:text-slate-600"
            />
          </div>
        </div>

        {/* Operations Table */}
        <div className="rounded-lg border border-slate-800 bg-slate-950/60 overflow-hidden">
          <div className="max-h-[340px] overflow-y-auto overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead className="sticky top-0 bg-slate-900 border-b border-slate-800 z-10">
                <tr className="text-[11px] font-mono uppercase text-slate-400">
                  <th className="py-2.5 px-3">Method</th>
                  <th className="py-2.5 px-3">Operation ID & Path</th>
                  <th className="py-2.5 px-3">Tags</th>
                  <th className="py-2.5 px-3">Region</th>
                  <th className="py-2.5 px-3">Idempotency</th>
                  <th className="py-2.5 px-3">Responses</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 text-xs">
                {filteredOps.map((op) => {
                  const isReg404 = region404Set.has(op.operation_id);
                  const isPostNoIdem = postNoIdemSet.has(op.operation_id);
                  return (
                    <tr
                      key={`${op.method}-${op.path}-${op.operation_id}`}
                      className="hover:bg-slate-900/70"
                    >
                      <td className="py-2 px-3 align-top">
                        <MethodBadge method={op.method} />
                      </td>
                      <td className="py-2 px-3 align-top">
                        <div className="font-mono font-semibold text-slate-100">
                          {op.operation_id}
                        </div>
                        <div className="font-mono text-[11px] text-slate-400 break-all">
                          {op.path}
                        </div>
                      </td>
                      <td className="py-2 px-3 align-top">
                        <div className="flex flex-wrap gap-1">
                          {op.tags.map((tag) => (
                            <span
                              key={tag}
                              className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-800 text-[10px] font-mono text-slate-300"
                            >
                              {tag}
                            </span>
                          ))}
                        </div>
                      </td>
                      <td className="py-2 px-3 align-top whitespace-nowrap font-mono text-[11px]">
                        {isReg404 ? (
                          <span className="px-1.5 py-0.5 rounded bg-rose-500/15 text-rose-300 border border-rose-500/40">
                            optional→404
                          </span>
                        ) : op.region_param ? (
                          <span className="text-emerald-400">
                            {op.region_param.required ? 'required' : 'optional'}
                          </span>
                        ) : (
                          <span className="text-slate-600">—</span>
                        )}
                      </td>
                      <td className="py-2 px-3 align-top whitespace-nowrap font-mono text-[11px]">
                        {op.method.toUpperCase() !== 'POST' ? (
                          <span className="text-slate-600">n/a</span>
                        ) : isPostNoIdem ? (
                          <span className="px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/35">
                            missing
                          </span>
                        ) : (
                          <span className="text-emerald-400">supported</span>
                        )}
                      </td>
                      <td className="py-2 px-3 align-top font-mono text-[11px] text-slate-400 whitespace-nowrap">
                        {op.responses.join(', ')}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          <div className="px-3.5 py-2 bg-slate-900/90 border-t border-slate-800 text-[11px] font-mono text-slate-400 flex items-center justify-between">
            <span>
              Showing {filteredOps.length} of {ops.length} operations
            </span>
            <span>
              429 declared: {audit.total_operations - audit.ops_missing_429_count}/{audit.total_operations} · 5xx declared: {audit.total_operations - audit.ops_missing_5xx_count}/{audit.total_operations}
            </span>
          </div>
        </div>
      </SectionCard>

      {/* Registry Slug Drift Matrix + Live Ask API 500-vs-503 Incident Card */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <div className="xl:col-span-7">
          <SectionCard
            title="Registry Slug Drift Matrix (apps.json vs connectors.json)"
            subtitle={`${audit.skills_apps_json_count} entries in skills/apps.json vs ${audit.connectors_json_count} entries in docs connectors.json · ${audit.slug_conflict_count} direct naming collisions`}
          >
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 mb-4">
              <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
                <div className="text-[10px] font-mono text-slate-500">connectors.json</div>
                <div className="text-lg font-mono font-bold text-slate-100">
                  {audit.connectors_json_count}
                </div>
              </div>
              <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
                <div className="text-[10px] font-mono text-slate-500">skills/apps.json</div>
                <div className="text-lg font-mono font-bold text-slate-100">
                  {audit.skills_apps_json_count}
                </div>
              </div>
              <div className="p-2.5 rounded-lg bg-slate-950 border border-rose-500/35">
                <div className="text-[10px] font-mono text-rose-300">Slug Conflicts</div>
                <div className="text-lg font-mono font-bold text-rose-300">
                  {audit.slug_conflict_count}
                </div>
              </div>
              <div className="p-2.5 rounded-lg bg-slate-950 border border-amber-500/30">
                <div className="text-[10px] font-mono text-amber-300">Unmatched Slugs</div>
                <div className="text-lg font-mono font-bold text-amber-300">
                  {audit.missing_in_apps_json_count} / {audit.missing_in_connectors_json_count}
                </div>
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-800 text-[11px] font-mono uppercase text-slate-400">
                    <th className="py-2 pr-3">Connector Display</th>
                    <th className="py-2 px-3">skills/apps.json</th>
                    <th className="py-2 pl-3">docs connectors.json</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70 text-xs">
                  {slugConflicts.map((c) => (
                    <tr key={c.app_slug} className="hover:bg-slate-950/40">
                      <td className="py-2 pr-3 text-slate-200 font-medium">{c.display}</td>
                      <td className="py-2 px-3 font-mono text-amber-300">{c.app_slug}</td>
                      <td className="py-2 pl-3 font-mono text-cyan-300">{c.connector_slug}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </SectionCard>
        </div>

        {/* Live docs.stacksync.com/api/ask 500-vs-503 Incident Card */}
        <div className="xl:col-span-5">
          <SectionCard
            title="Live Incident: docs.stacksync.com/api/ask Contract Violation"
            subtitle="Observed HTTP 500 (0 bytes) where documented OpenAPI/docs contract specifies HTTP 503."
            action={
              audit.ask_api_contract_violation ? (
                <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded text-[11px] font-mono font-bold bg-rose-500/20 text-rose-300 border border-rose-500/40">
                  <AlertCircle className="w-3.5 h-3.5" />
                  500 ≠ 503
                </span>
              ) : null
            }
          >
            <div className="space-y-3 text-xs">
              <div className="grid grid-cols-2 gap-2.5">
                <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                  <div className="text-[10px] font-mono uppercase text-slate-500">
                    Documented Status
                  </div>
                  <div className="text-xl font-mono font-bold text-emerald-400 mt-0.5">
                    HTTP {askProbe.documented_unavailable_status ?? 503}
                  </div>
                </div>
                <div className="p-3 rounded-lg bg-rose-950/30 border border-rose-500/40">
                  <div className="text-[10px] font-mono uppercase text-rose-300">
                    Observed Live Status
                  </div>
                  <div className="text-xl font-mono font-bold text-rose-300 mt-0.5">
                    HTTP {askProbe.observed_http_status ?? 500}{' '}
                    <span className="text-xs font-normal text-rose-300/80">
                      ({askProbe.observed_body_bytes ?? 0}B body)
                    </span>
                  </div>
                </div>
              </div>

              <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-1.5 font-mono text-[11px]">
                <div>
                  <span className="text-slate-500">REST:</span>{' '}
                  <span className="text-cyan-300">{askProbe.endpoint}</span>
                </div>
                <div>
                  <span className="text-slate-500">MCP:</span>{' '}
                  <span className="text-cyan-300">{askProbe.mcp_endpoint}</span>
                </div>
                <div>
                  <span className="text-slate-500">CF-Ray:</span>{' '}
                  <span className="text-slate-300">{askProbe.cf_ray}</span>
                </div>
              </div>

              <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 font-mono text-[11px] text-rose-200">
                <div className="text-[10px] uppercase text-rose-400 mb-1">
                  MCP tools/call: ask response
                </div>
                {askProbe.observed_mcp_error}
              </div>

              <div className="text-[11px] text-slate-400">
                Docs UI Banner:{' '}
                <span className="font-mono text-slate-300">&ldquo;{askProbe.observed_ui_message}&rdquo;</span>
              </div>
            </div>
          </SectionCard>
        </div>
      </div>

      {/* Interactive Sentry URL Scrubber Live Tester */}
      <SectionCard
        title="Interactive Sentry URL Scrubber Live Tester (workflows-cdk Patch #02)"
        subtitle="Compare naive legacy .split('?')[0] (leaks user:pass@ credentials & #fragments) vs patched sanitizeSentryUrl()."
        action={
          legacyLeaked ? (
            <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded text-xs font-mono font-semibold bg-rose-500/15 text-rose-300 border border-rose-500/40">
              <ShieldAlert className="w-3.5 h-3.5" />
              LEGACY SCRUB LEAKED SENSITIVE PARTS
            </span>
          ) : (
            <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded text-xs font-mono font-semibold bg-emerald-500/15 text-emerald-300 border border-emerald-500/40">
              <ShieldCheck className="w-3.5 h-3.5" />
              NO EXTRA LEAK ON THIS URL
            </span>
          )
        }
      >
        <div className="flex flex-wrap gap-2 mb-3">
          {SAMPLE_SENTRY_URLS.map((s) => (
            <button
              key={s.label}
              type="button"
              onClick={() => setSentryInput(s.url)}
              className="px-2.5 py-1 rounded-md text-[11px] font-mono bg-slate-950 hover:bg-slate-800 text-slate-300 border border-slate-800 transition-colors cursor-pointer"
            >
              {s.label}
            </button>
          ))}
        </div>

        <div className="relative mb-4">
          <Link2 className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={sentryInput}
            onChange={(e) => setSentryInput(e.target.value)}
            placeholder="Enter any URL with user:pass@, ?token=, or #fragment..."
            className="w-full pl-9 pr-3 py-2.5 rounded-lg bg-slate-950 border border-slate-700 focus:border-indigo-500 focus:outline-none text-xs font-mono text-slate-100"
          />
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          <div
            className={`p-3.5 rounded-lg border ${
              legacyLeaked
                ? 'bg-rose-950/25 border-rose-500/40'
                : 'bg-slate-950 border-slate-800'
            }`}
          >
            <div className="text-[11px] font-mono font-semibold text-rose-300 mb-1.5">
              Legacy workflows-cdk: url.split(&quot;?&quot;)[0]
            </div>
            <div className="font-mono text-xs text-slate-200 break-all">{legacyScrub}</div>
          </div>

          <div className="p-3.5 rounded-lg bg-emerald-950/20 border border-emerald-500/40">
            <div className="text-[11px] font-mono font-semibold text-emerald-300 mb-1.5">
              Patched sanitizeSentryUrl(url) — Python/TS Parity
            </div>
            <div className="font-mono text-xs text-emerald-200 break-all">{patchedScrub}</div>
          </div>
        </div>
      </SectionCard>

      {/* Verified Upstream Patches Unified Diff Viewer */}
      <SectionCard
        title="Verified Upstream Patches (3 Stacksync Repositories)"
        subtitle="Clean git unified diffs tested directly against live upstream commits."
        action={<CopyButton text={activePatch.diff} label="Copy Patch Diff" />}
      >
        {/* Patch Selector Cards */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 mb-4">
          {UPSTREAM_PATCHES.map((patch) => {
            const active = patch.id === activePatch.id;
            return (
              <button
                key={patch.id}
                type="button"
                onClick={() => setSelectedPatchId(patch.id)}
                className={`text-left p-3.5 rounded-xl border transition-all cursor-pointer ${
                  active
                    ? 'bg-indigo-500/10 border-indigo-500/60'
                    : 'bg-slate-950/60 border-slate-800 hover:border-slate-700'
                }`}
              >
                <div className="flex items-center justify-between gap-2 mb-1.5">
                  <span className="inline-flex items-center gap-1 text-[11px] font-mono text-cyan-300">
                    <GitBranch className="w-3 h-3" />
                    {patch.repo.split('/')[1]}@{patch.commit}
                  </span>
                  <SeverityBadge severity={patch.severity} />
                </div>
                <div className="text-xs font-semibold text-slate-100 leading-snug">
                  {patch.title}
                </div>
                <div className="text-[10px] font-mono text-slate-500 mt-1.5 truncate">
                  {patch.filename}
                </div>
              </button>
            );
          })}
        </div>

        {/* Before / After & Repro CLI */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 mb-3">
          <div className="p-3 rounded-lg bg-rose-950/20 border border-rose-500/30">
            <div className="text-[10px] font-mono uppercase text-rose-300 font-semibold mb-1">
              Before Patch
            </div>
            <p className="text-xs text-slate-300 leading-relaxed">{activePatch.beforeOutcome}</p>
          </div>
          <div className="p-3 rounded-lg bg-emerald-950/20 border border-emerald-500/30">
            <div className="text-[10px] font-mono uppercase text-emerald-300 font-semibold mb-1">
              After Patch
            </div>
            <p className="text-xs text-slate-300 leading-relaxed">{activePatch.afterOutcome}</p>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 p-2.5 rounded-lg bg-slate-950 border border-slate-800 mb-3">
          <div className="flex items-center gap-2 min-w-0">
            <Terminal className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
            <code className="text-[11px] font-mono text-slate-300 truncate">
              {activePatch.verifyCommand}
            </code>
          </div>
          <CopyButton text={activePatch.verifyCommand} label="Copy CLI" />
        </div>

        {/* Syntax-Styled Unified Diff */}
        <div className="rounded-lg bg-slate-950 border border-slate-800 overflow-hidden">
          <div className="flex items-center justify-between px-3.5 py-2 bg-slate-900/90 border-b border-slate-800 text-[11px] font-mono text-slate-400">
            <span className="inline-flex items-center gap-1.5">
              <FileCode2 className="w-3.5 h-3.5 text-indigo-400" />
              patches/{activePatch.filename}
            </span>
            <span>{activePatch.filesChanged.join(', ')}</span>
          </div>
          <pre className="p-3.5 text-[11px] font-mono overflow-x-auto max-h-[380px] overflow-y-auto leading-relaxed">
            {activePatch.diff.split('\n').map((line, i) => {
              let cls = 'text-slate-300';
              if (line.startsWith('+++') || line.startsWith('---') || line.startsWith('diff --git')) {
                cls = 'text-slate-200 font-semibold';
              } else if (line.startsWith('@@')) {
                cls = 'text-cyan-300 bg-cyan-500/10 -mx-3.5 px-3.5 block';
              } else if (line.startsWith('+')) {
                cls = 'text-emerald-300 bg-emerald-500/10 -mx-3.5 px-3.5 block';
              } else if (line.startsWith('-')) {
                cls = 'text-rose-300 bg-rose-500/10 -mx-3.5 px-3.5 block';
              }
              return (
                <span key={i} className={`${cls} block`}>
                  {line || ' '}
                </span>
              );
            })}
          </pre>
        </div>
      </SectionCard>
    </div>
  );
}

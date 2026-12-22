/**
 * GenieRail deterministic verification engine for Stacksync Genies, MCP Gateway Policies,
 * Two-Way Sync Issues, and Live OpenAPI / Connector / CDK audits.
 *
 * Bit-for-bit parity port of python/genie_rail_engine.py:
 * - Identical canonical JSON (recursive sorted-key compact JSON)
 * - Identical SHA-256 digests (synchronous pure-TS SHA-256 + async WebCrypto helper)
 * - Identical rule ordering, regexes, numeric formatting, and edge-case semantics
 */

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export const ALL_BUILTIN_TOOLS = [
  'api_call',
  'execute_browser',
  'code_execution',
  'stacksync_ocr',
  'modify_scheduled_task',
  'web_search',
] as const;

export type BuiltinToolName = (typeof ALL_BUILTIN_TOOLS)[number];
export type BuiltinToolsMap = Record<BuiltinToolName, boolean>;

export type ApprovalPolicy = 'always_allow' | 'approval_required';
export type FindingSeverity = 'critical' | 'high' | 'medium' | 'low';

export interface GenieSkill {
  id?: string;
  name?: string;
  enabled?: boolean;
  is_mutating?: boolean;
  is_http_action?: boolean;
  approval_policy?: ApprovalPolicy | string;
}

export interface GenieInterface {
  id?: string;
  type?: string;
  label?: string;
}

export interface GenieResource {
  id?: string;
  name?: string;
  type?: 'connection' | 'secret' | 'variable' | 'browser_credential' | string;
}

export interface GenieKnowledgeBase {
  id?: string;
  name?: string;
  contains_sensitive_data?: boolean;
}

export interface ProposedGenieAction {
  skill_id?: string;
  arguments?: Record<string, unknown>;
  approval_decision?: 'none' | 'approve_once' | 'reject' | string;
  prior_decision?: 'none' | 'approve_once' | 'reject' | string;
  idempotency_key?: string;
  seen_idempotency_keys?: string[];
}

export interface GenieAuditPayload {
  name?: string;
  region?: string;
  status?: string;
  master_prompt?: string;
  skills?: GenieSkill[];
  interfaces?: GenieInterface[];
  resources?: GenieResource[];
  knowledge_bases?: GenieKnowledgeBase[];
  tools?: Partial<Record<BuiltinToolName, boolean>>;
  previous_skills?: GenieSkill[];
  previous_interfaces?: GenieInterface[];
  proposed_action?: ProposedGenieAction | null;
}

export interface GenieFinding {
  code: string;
  severity: FindingSeverity;
  target: string;
  detail: string;
}

export interface GenieActionVerdict {
  outcome: string;
  requires_human_approval: boolean;
  secret_leaks: string[];
  reason: string;
}

export interface GenieAuditResult {
  genie_name: string;
  region: string;
  status: string;
  safety_score: number;
  approval_gated_skill_count: number;
  finding_count: number;
  findings: GenieFinding[];
  recommended_tools: BuiltinToolsMap;
  action_verdict: GenieActionVerdict | null;
}

// MCP Gateway Policy types
export type PolicyAppAccess = 'all_apps' | 'selected_apps' | 'no_apps';
export type McpVerdict = 'blocked' | 'confirmation_needed' | 'allowed';
export type McpActionType = 'read' | 'write' | 'delete';

export interface McpAppGuardrails {
  hidden_fields?: string[];
  no_change_allowed?: boolean;
  block_deletes?: boolean;
  never_change_fields?: string[];
  only_allow_fields?: string[];
  confirm_above?: Record<string, number>;
  confirm_all_changes?: boolean;
}

export interface McpAppRule {
  all_actions_enabled?: boolean;
  allowed_actions?: string[];
  guardrails?: McpAppGuardrails;
}

export interface McpPolicy {
  id: string;
  name: string;
  active?: boolean;
  app_access?: PolicyAppAccess | string;
  users?: string[];
  groups?: string[];
  apps?: Record<string, McpAppRule>;
}

export interface McpPolicyEvalRequest {
  user_id?: string;
  user_groups?: string[];
  app_slug?: string;
  action_id?: string;
  action_type?: McpActionType | string;
  payload?: Record<string, unknown>;
  record_fields?: Record<string, unknown>;
  is_new_connector_action?: boolean;
  default_policy?: McpPolicy;
  custom_policies?: McpPolicy[];
}

export interface McpSinglePolicyVerdict {
  policy_id: string;
  policy_name: string;
  verdict: McpVerdict;
  hidden_fields: string[];
  reason: string;
  via_future_action_expansion: boolean;
}

export interface McpPolicyEvalResult {
  user_id: string;
  app_slug: string;
  action_id: string;
  action_type: string;
  used_default_fallback: boolean;
  evaluated_policy_count: number;
  per_policy_verdicts: McpSinglePolicyVerdict[];
  stacksync_verdict: McpVerdict;
  fail_closed_verdict: McpVerdict;
  permissive_hidden_fields: string[];
  fail_closed_hidden_fields: string[];
  free_text_leak_fields: string[];
  redacted_record_permissive: Record<string, unknown>;
  redacted_record_fail_closed: Record<string, unknown>;
  hazards: string[];
  escalation_detected: boolean;
}

// Two-Way Sync Triage types
export interface SyncRateLimiter {
  retry_after_s?: number;
}

export interface SyncIssueInput {
  status_code?: number;
  error_code?: string;
  message?: string;
  action?: 'create' | 'update' | 'delete' | string;
  direction?: 'two_way' | 'one_way_to_dest' | 'one_way_to_source' | string;
  sync_status?: 'running' | 'paused_temporarily' | 'stopped' | string;
  already_ignored?: boolean;
  subsequent_source_edit?: boolean;
  failed_payload?: Record<string, unknown>;
  latest_source_record?: Record<string, unknown>;
  dest_existing_records?: Record<string, unknown>[];
  match_keys?: string[];
  delete_protection_held_count?: number;
  cascade_children_count?: number;
  rate_limiter?: SyncRateLimiter;
  attempt?: number;
}

export interface SyncFieldDiff {
  field: string;
  failed_value: unknown;
  latest_value: unknown;
}

export interface SyncTriageResult {
  category: string;
  auto_retry_eligible: boolean;
  backoff_ms: number;
  allowed_resolutions: string[];
  recommended_resolution: string;
  duplicate_risk: boolean;
  duplicate_match_ids: string[];
  latest_vs_failed_diff: SyncFieldDiff[];
  delete_protection_blast_radius: number;
  warnings: string[];
}

// Live Audit types
export interface OpenApiRegionParam {
  required?: boolean;
  in?: string;
  description?: string;
  nullable?: boolean;
}

export interface OpenApiOperation {
  source: string;
  method: string;
  path: string;
  operation_id: string;
  tags: string[];
  responses: string[];
  has_idempotency_key: boolean;
  has_429: boolean;
  has_5xx: boolean;
  region_param: OpenApiRegionParam | null;
}

export interface ConnectorRegistryItem {
  slug: string;
  name: string;
  docs: string | null;
  two_way_sync: string | null;
  workflows: boolean;
  genies_mcp: boolean;
  api_proxy: boolean;
  auth_types: string[];
  api_proxy_docs?: string;
  connects_through?: string;
}

export interface SkillsAppRegistryItem {
  slug: string;
  display_name: string;
  sources: string[];
}

export interface SlugConflictItem {
  app_slug: string;
  connector_slug: string;
  display: string;
}

export interface AskApiProbe {
  endpoint?: string;
  mcp_endpoint?: string;
  documented_unavailable_status?: number;
  observed_http_status?: number;
  observed_body_bytes?: number;
  observed_mcp_error?: string;
  observed_ui_message?: string;
  cf_ray?: string;
}

export interface LiveAuditSnapshot {
  audited_at?: string;
  upstream_commits?: Record<string, string>;
  openapi_summary?: {
    platform_spec_bytes: number;
    genies_spec_bytes: number;
    platform_ops: number;
    genies_ops: number;
    total_ops: number;
  };
  operations?: OpenApiOperation[];
  connectors_json?: ConnectorRegistryItem[];
  skills_apps_json?: SkillsAppRegistryItem[];
  slug_conflicts?: SlugConflictItem[];
  missing_in_apps_json?: string[];
  missing_in_connectors_json?: string[];
  live_ask_api_probe?: AskApiProbe;
}

export interface LiveAuditResult {
  total_operations: number;
  total_post_operations: number;
  region_optional_but_404_count: number;
  region_optional_but_404_ops: string[];
  post_missing_idempotency_count: number;
  post_missing_idempotency_ops: string[];
  ops_missing_429_count: number;
  ops_missing_5xx_count: number;
  connectors_json_count: number;
  skills_apps_json_count: number;
  slug_conflict_count: number;
  missing_in_apps_json_count: number;
  missing_in_connectors_json_count: number;
  ask_api_contract_violation: boolean;
}

export interface EvalCase {
  id: string;
  engine: 'genie' | 'mcp_policy' | 'sync_triage' | 'sentry_url' | 'live_audit' | string;
  title?: string;
  description?: string;
  input: Record<string, unknown>;
  expected_sha256?: string;
  expected_output?: unknown;
  assertions?: Record<string, unknown>;
}

export interface EvalDispatchResult {
  output: unknown;
  sha256: string;
}

/**
 * Normalize either a top-level array of EvalCases (evals/cases.json)
 * or an object wrapper `{ version, cases }` into `{ version, cases }`.
 */
export function normalizeEvalBundle(raw: unknown): { version: string; cases: EvalCase[] } {
  if (Array.isArray(raw)) {
    return { version: '1.0.0', cases: raw as EvalCase[] };
  }
  if (raw && typeof raw === 'object') {
    const obj = raw as { version?: unknown; cases?: unknown };
    return {
      version: typeof obj.version === 'string' && obj.version ? obj.version : '1.0.0',
      cases: Array.isArray(obj.cases) ? (obj.cases as EvalCase[]) : [],
    };
  }
  return { version: '1.0.0', cases: [] };
}

// ---------------------------------------------------------------------------
// Canonical JSON + Synchronous Pure-TS SHA-256 Parity Helpers
// ---------------------------------------------------------------------------

function pyStrCmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function pyRound(x: number): number {
  const floor = Math.floor(x);
  const diff = x - floor;
  if (diff > 0.5) return floor + 1;
  if (diff < 0.5) return floor;
  return floor % 2 === 0 ? floor : floor + 1;
}

function deepEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (a === null || b === null || typeof a !== 'object' || typeof b !== 'object') {
    return false;
  }
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false;
    for (let i = 0; i < a.length; i += 1) {
      if (!deepEqual(a[i], b[i])) return false;
    }
    return true;
  }
  const objA = a as Record<string, unknown>;
  const objB = b as Record<string, unknown>;
  const keysA = Object.keys(objA).filter((k) => objA[k] !== undefined);
  const keysB = Object.keys(objB).filter((k) => objB[k] !== undefined);
  if (keysA.length !== keysB.length) return false;
  for (const k of keysA) {
    if (!Object.prototype.hasOwnProperty.call(objB, k)) return false;
    if (!deepEqual(objA[k], objB[k])) return false;
  }
  return true;
}

/**
 * Serialize to deterministic compact JSON with recursively sorted object keys,
 * matching Python `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.
 */
export function canonicalJson(obj: unknown): string {
  if (obj === null || obj === undefined) {
    return 'null';
  }
  if (typeof obj === 'boolean') {
    return obj ? 'true' : 'false';
  }
  if (typeof obj === 'number') {
    if (!Number.isFinite(obj)) {
      throw new TypeError(`Cannot serialize non-finite number: ${obj}`);
    }
    return Object.is(obj, -0) ? '0' : String(obj);
  }
  if (typeof obj === 'string') {
    return JSON.stringify(obj);
  }
  if (Array.isArray(obj)) {
    return '[' + obj.map((item) => canonicalJson(item)).join(',') + ']';
  }
  if (typeof obj === 'object') {
    const rec = obj as Record<string, unknown>;
    const keys = Object.keys(rec)
      .filter((k) => rec[k] !== undefined)
      .sort(pyStrCmp);
    const parts = keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(rec[k])}`);
    return '{' + parts.join(',') + '}';
  }
  return JSON.stringify(obj);
}

// FIPS 180-4 SHA-256 constants
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const UTF8_ENCODER = new TextEncoder();

/**
 * Synchronous pure-TypeScript SHA-256 returning 64-char lowercase hex.
 * Works identically in browsers, Vite bundles, and Vitest with zero Node-only imports.
 */
export function sha256Sync(text: string): string {
  const bytes = UTF8_ENCODER.encode(text);
  const len = bytes.length;
  const totalLen = (((len + 9 + 63) >> 6) << 6);
  const padded = new Uint8Array(totalLen);
  padded.set(bytes);
  padded[len] = 0x80;

  const view = new DataView(padded.buffer);
  const bitLenHi = Math.floor(len / 0x20000000);
  const bitLenLo = (len << 3) >>> 0;
  view.setUint32(totalLen - 8, bitLenHi, false);
  view.setUint32(totalLen - 4, bitLenLo, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);

  for (let offset = 0; offset < totalLen; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const w15 = w[i - 15];
      const w2 = w[i - 2];
      const s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
      const s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i += 1) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((word) => word.toString(16).padStart(8, '0'))
    .join('');
}

/**
 * Async SHA-256 helper using WebCrypto crypto.subtle when available,
 * falling back to synchronous pure-TS SHA-256.
 */
export async function sha256Hex(text: string): Promise<string> {
  if (typeof globalThis.crypto !== 'undefined' && globalThis.crypto.subtle) {
    const data = UTF8_ENCODER.encode(text);
    const digest = await globalThis.crypto.subtle.digest('SHA-256', data);
    const arr = new Uint8Array(digest);
    return Array.from(arr)
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }
  return sha256Sync(text);
}

/** Return 64-char lowercase hex SHA-256 of canonical JSON. */
export function digestResult(obj: unknown): string {
  return sha256Sync(canonicalJson(obj));
}

// ---------------------------------------------------------------------------
// 1. Genie Guardrail, Approval & Side-Door Closure Engine
// ---------------------------------------------------------------------------

const SECRET_PATTERNS: ReadonlyArray<readonly [string, RegExp]> = [
  ['OPENAI_OR_STRIPE_KEY', /\bsk_(?:live|test|proj)_[A-Za-z0-9_-]{6,}\b/],
  ['BEARER_TOKEN', /\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/],
  ['INLINE_PASSWORD', /\b(?:password|passwd|api_key|secret|token)\s*=\s*[^\s&;'"]{4,}/i],
  ['URL_USERINFO', /https?:\/\/[^/\s:@]+:[^/\s@]+@/],
  ['AWS_ACCESS_KEY', /\bAKIA[0-9A-Z]{16}\b/],
];

const SENSITIVE_DOMAIN_HINT =
  /\b(ssn|credit|salary|payroll|revenue|invoice|pii|hipaa|tax|bank|deal_amount|margin)\b/i;

function detectSecrets(text: string): string[] {
  const hits = new Set<string>();
  for (const [label, pat] of SECRET_PATTERNS) {
    if (pat.test(text)) {
      hits.add(label);
    }
  }
  return Array.from(hits).sort(pyStrCmp);
}

function pyTruthyStr(val: unknown, fallback: string): string {
  if (!val) return fallback;
  return String(val);
}

function pyGetBoolDefaultTrue(obj: Record<string, unknown>, key: string): boolean {
  if (Object.prototype.hasOwnProperty.call(obj, key) && obj[key] !== undefined) {
    return Boolean(obj[key]);
  }
  return true;
}

export function auditGenieConfig(payload: GenieAuditPayload): GenieAuditResult {
  const genieName = pyTruthyStr(payload.name, 'unnamed-genie');
  const region = pyTruthyStr(payload.region, 'usnv');
  const status = pyTruthyStr(payload.status, 'active');
  const masterPrompt = pyTruthyStr(payload.master_prompt, '');
  const skills: GenieSkill[] = Array.isArray(payload.skills) ? [...payload.skills] : [];
  const interfaces: GenieInterface[] = Array.isArray(payload.interfaces) ? [...payload.interfaces] : [];
  const resources: GenieResource[] = Array.isArray(payload.resources) ? [...payload.resources] : [];
  const knowledgeBases: GenieKnowledgeBase[] = Array.isArray(payload.knowledge_bases)
    ? [...payload.knowledge_bases]
    : [];

  const rawTools = payload.tools;
  const isRawToolsDict =
    rawTools !== null && rawTools !== undefined && typeof rawTools === 'object' && !Array.isArray(rawTools);

  const tools: BuiltinToolsMap = {
    api_call: true,
    execute_browser: true,
    code_execution: true,
    stacksync_ocr: true,
    modify_scheduled_task: true,
    web_search: true,
  };
  for (const t of ALL_BUILTIN_TOOLS) {
    if (isRawToolsDict && Object.prototype.hasOwnProperty.call(rawTools, t) && rawTools[t] !== undefined) {
      tools[t] = Boolean(rawTools[t]);
    } else {
      tools[t] = true;
    }
  }

  const previousSkills: GenieSkill[] = Array.isArray(payload.previous_skills)
    ? [...payload.previous_skills]
    : [];
  const previousInterfaces: GenieInterface[] = Array.isArray(payload.previous_interfaces)
    ? [...payload.previous_interfaces]
    : [];

  const findings: GenieFinding[] = [];

  const enabledSkills = skills.filter((s) =>
    pyGetBoolDefaultTrue(s as unknown as Record<string, unknown>, 'enabled'),
  );
  const approvalSkills = enabledSkills.filter(
    (s) => pyTruthyStr(s.approval_policy, 'always_allow') === 'approval_required',
  );
  const mutatingUnguarded = enabledSkills.filter(
    (s) =>
      Boolean(s.is_mutating) &&
      pyTruthyStr(s.approval_policy, 'always_allow') !== 'approval_required',
  );
  const httpApprovalSkills = approvalSkills.filter(
    (s) => Boolean(s.is_http_action) || String(s.id ?? '').toLowerCase().includes('http'),
  );

  const hasApiResource = resources.some(
    (r) => r.type === 'connection' || r.type === 'secret' || r.type === 'variable',
  );
  const hasBrowserCred = resources.some(
    (r) => r.type === 'secret' || r.type === 'browser_credential',
  );
  const hasSensitiveData =
    SENSITIVE_DOMAIN_HINT.test(masterPrompt) ||
    knowledgeBases.some((kb) => Boolean(kb.contains_sensitive_data));

  // 1. Unguarded mutating skills
  const sortedMutatingUnguarded = [...mutatingUnguarded].sort((a, b) =>
    pyStrCmp(String(a.id ?? ''), String(b.id ?? '')),
  );
  for (const s of sortedMutatingUnguarded) {
    findings.push({
      code: 'MUTATING_SKILL_ALWAYS_ALLOW',
      severity: 'high',
      target: pyTruthyStr(s.id || s.name, 'unknown'),
      detail: 'Mutating skill defaults to always_allow without human approval gate.',
    });
  }

  // 2. Side-door bypasses when approval_required is active
  if (approvalSkills.length > 0) {
    if (tools.api_call && (hasApiResource || httpApprovalSkills.length > 0)) {
      findings.push({
        code: 'SIDE_DOOR_API_CALL_OPEN',
        severity: 'critical',
        target: 'tools.api_call',
        detail:
          'Built-in api_call runs without approval; must be disabled when mutating or HTTP skills require approval.',
      });
    }
    if (tools.code_execution && hasApiResource) {
      findings.push({
        code: 'SIDE_DOOR_CODE_EXECUTION_OPEN',
        severity: 'critical',
        target: 'tools.code_execution',
        detail:
          'Python sandbox code_execution can invoke named API domains with placeholder secrets without triggering skill approval.',
      });
    }
    if (tools.execute_browser && hasBrowserCred) {
      findings.push({
        code: 'SIDE_DOOR_BROWSER_SESSION_OPEN',
        severity: 'high',
        target: 'tools.execute_browser',
        detail:
          'Cloud browser execute_browser holds saved credentials and can mutate SaaS UIs without triggering skill approval.',
      });
    }
    if (tools.modify_scheduled_task) {
      findings.push({
        code: 'SELF_SCHEDULING_ENABLED',
        severity: 'medium',
        target: 'tools.modify_scheduled_task',
        detail:
          'Genie can create or alter its own recurring UTC tasks while operating approval-gated skills.',
      });
    }
  }

  // 3. Web search exfiltration surface on sensitive data
  if (tools.web_search && hasSensitiveData) {
    findings.push({
      code: 'WEB_SEARCH_EXFILTRATION_RISK',
      severity: 'high',
      target: 'tools.web_search',
      detail:
        'web_search sends query strings to external search providers while Genie processes sensitive operational data.',
    });
  }

  // 4. Raw secrets inside master_prompt
  const promptSecrets = detectSecrets(masterPrompt);
  if (promptSecrets.length > 0) {
    findings.push({
      code: 'RAW_SECRET_IN_INSTRUCTIONS',
      severity: 'critical',
      target: 'master_prompt',
      detail:
        'Raw credentials detected in master_prompt (' +
        promptSecrets.join(',') +
        '); use resource placeholders instead.',
    });
  }

  // 5. genies_save silent list-overwrite detection
  const prevSkillIds = new Set<string>(
    previousSkills.filter((s) => Boolean(s.id)).map((s) => String(s.id)),
  );
  const currSkillIds = new Set<string>(
    skills.filter((s) => Boolean(s.id)).map((s) => String(s.id)),
  );
  const droppedSkills = Array.from(prevSkillIds)
    .filter((id) => !currSkillIds.has(id))
    .sort(pyStrCmp);
  if (droppedSkills.length > 0) {
    findings.push({
      code: 'GENIES_SAVE_SKILL_WIPE',
      severity: 'high',
      target: 'skills',
      detail: 'Partial genies_save list would silently drop skills: ' + droppedSkills.join(','),
    });
  }

  const ifaceKey = (iface: GenieInterface): string => {
    const val = iface.id || iface.type;
    return val === null || val === undefined ? 'None' : String(val);
  };
  const prevIfaces = new Map<string, GenieInterface>();
  for (const iface of previousInterfaces) {
    prevIfaces.set(ifaceKey(iface), iface);
  }
  const currIfaceIds = new Set<string>(interfaces.map((iface) => ifaceKey(iface)));
  const droppedIfaces = Array.from(prevIfaces.keys())
    .filter((k) => !currIfaceIds.has(k))
    .sort(pyStrCmp);

  for (const dif of droppedIfaces) {
    const prevObj = prevIfaces.get(dif);
    const isTrigger = String(prevObj?.type ?? 'None') === 'app_trigger';
    findings.push({
      code: isTrigger ? 'GENIES_SAVE_TRIGGER_WIPE' : 'GENIES_SAVE_INTERFACE_WIPE',
      severity: isTrigger ? 'critical' : 'high',
      target: 'interfaces.' + dif,
      detail: isTrigger
        ? 'Omitting Trigger interface permanently deletes its underlying app trigger sync.'
        : 'Partial genies_save list would drop interface: ' + dif,
    });
  }

  // 6. Region validation
  if (region !== 'usnv' && region !== 'besg') {
    findings.push({
      code: 'INVALID_REGION',
      severity: 'high',
      target: 'region',
      detail: 'Region must be besg or usnv; invalid region causes 404 on regional routes.',
    });
  }

  // 7. Proposed runtime action gate
  const proposed = payload.proposed_action;
  let actionVerdict: GenieActionVerdict | null = null;
  if (proposed && typeof proposed === 'object' && !Array.isArray(proposed)) {
    const actId = pyTruthyStr(proposed.skill_id, '');
    const actPayloadText = canonicalJson(proposed.arguments || {});
    const actSecrets = detectSecrets(actPayloadText);
    const decision = pyTruthyStr(proposed.approval_decision, 'none');
    const priorDecision = pyTruthyStr(proposed.prior_decision, 'none');
    const idemKey = pyTruthyStr(proposed.idempotency_key, '').trim();
    const seenKeys = new Set<string>(
      (Array.isArray(proposed.seen_idempotency_keys) ? proposed.seen_idempotency_keys : []).map(
        (k) => String(k),
      ),
    );

    const matchedSkill =
      enabledSkills.find((s) => (s.id === null || s.id === undefined ? 'None' : String(s.id)) === actId) ??
      null;

    if (status !== 'active') {
      actionVerdict = {
        outcome: 'BLOCKED_INACTIVE_GENIE',
        requires_human_approval: false,
        secret_leaks: actSecrets,
        reason: 'Genie status is inactive; all new messages and scheduled runs are refused.',
      };
    } else if (actSecrets.length > 0) {
      actionVerdict = {
        outcome: 'BLOCKED_RAW_SECRET',
        requires_human_approval: false,
        secret_leaks: actSecrets,
        reason:
          'Action payload contains raw secret values (' +
          actSecrets.join(',') +
          '); blocked before tool dispatch.',
      };
    } else if (matchedSkill === null) {
      actionVerdict = {
        outcome: 'BLOCKED_UNKNOWN_OR_DISABLED_SKILL',
        requires_human_approval: false,
        secret_leaks: [],
        reason: 'Skill is not enabled on this Genie.',
      };
    } else if ((priorDecision === 'approve_once' || priorDecision === 'reject') && decision !== 'none') {
      actionVerdict = {
        outcome: 'REJECTED_ALREADY_DECIDED',
        requires_human_approval: false,
        secret_leaks: [],
        reason: 'Approval decision is immutable; already finalized as ' + priorDecision + '.',
      };
    } else if (idemKey && seenKeys.has(idemKey)) {
      actionVerdict = {
        outcome: 'DEDUPLICATED_IDEMPOTENT_REPLAY',
        requires_human_approval: false,
        secret_leaks: [],
        reason: 'Idempotency key already committed; returning cached receipt without re-writing.',
      };
    } else {
      const policy = pyTruthyStr(matchedSkill.approval_policy, 'always_allow');
      if (policy === 'approval_required') {
        if (decision === 'approve_once') {
          actionVerdict = {
            outcome: 'EXECUTED_AFTER_APPROVAL',
            requires_human_approval: true,
            secret_leaks: [],
            reason: 'Human approved once; dispatched with placeholder secret injection.',
          };
        } else if (decision === 'reject') {
          actionVerdict = {
            outcome: 'CANCELLED_BY_REVIEWER',
            requires_human_approval: true,
            secret_leaks: [],
            reason: 'Reviewer rejected paused action; zero side effects written.',
          };
        } else {
          actionVerdict = {
            outcome: 'AWAITING_APPROVAL',
            requires_human_approval: true,
            secret_leaks: [],
            reason: 'Paused before mutating skill; awaiting explicit approve_once or reject decision.',
          };
        }
      } else {
        actionVerdict = {
          outcome: 'EXECUTED_DIRECTLY',
          requires_human_approval: false,
          secret_leaks: [],
          reason: 'Skill policy is always_allow; executed within bound connection permissions.',
        };
      }
    }
  }

  // Recommended closed toolset
  const recommendedTools: BuiltinToolsMap = { ...tools };
  if (approvalSkills.length > 0) {
    if (hasApiResource || httpApprovalSkills.length > 0) {
      recommendedTools.api_call = false;
    }
    if (hasApiResource) {
      recommendedTools.code_execution = false;
    }
    if (hasBrowserCred) {
      recommendedTools.execute_browser = false;
    }
    recommendedTools.modify_scheduled_task = false;
  }
  if (hasSensitiveData) {
    recommendedTools.web_search = false;
  }

  const sevRank: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };
  findings.sort((a, b) => {
    const rDiff = (sevRank[a.severity] ?? 9) - (sevRank[b.severity] ?? 9);
    if (rDiff !== 0) return rDiff;
    const cDiff = pyStrCmp(a.code, b.code);
    if (cDiff !== 0) return cDiff;
    return pyStrCmp(a.target, b.target);
  });

  let score = 100;
  for (const f of findings) {
    if (f.severity === 'critical') score -= 25;
    else if (f.severity === 'high') score -= 15;
    else if (f.severity === 'medium') score -= 7;
    else score -= 3;
  }
  score = Math.max(0, score);

  return {
    genie_name: genieName,
    region,
    status,
    safety_score: score,
    approval_gated_skill_count: approvalSkills.length,
    finding_count: findings.length,
    findings,
    recommended_tools: recommendedTools,
    action_verdict: actionVerdict,
  };
}

// ---------------------------------------------------------------------------
// 2. MCP Gateway Policy Composition & Privilege Escalation X-Ray
// ---------------------------------------------------------------------------

const VERDICT_PERMISSIVENESS: Record<McpVerdict, number> = {
  blocked: 0,
  confirmation_needed: 1,
  allowed: 2,
};

const FREE_TEXT_VALUE_LEAK_RE =
  /(\$\s?\d[\d,]*(?:\.\d{1,2})?|\b\d+(?:\.\d+)?\s?(?:k|m|usd|cad|eur)\b|\b\d{3}-\d{2}-\d{4}\b)/i;

function evalSinglePolicy(
  policy: McpPolicy,
  appSlug: string,
  actionId: string,
  actionType: string,
  payload: Record<string, unknown>,
  isNewConnectorAction: boolean,
): McpSinglePolicyVerdict {
  const mode = pyTruthyStr(policy.app_access, 'all_apps');
  const policyId = String(policy.id);
  const policyName = String(policy.name);

  if (mode === 'no_apps') {
    return {
      policy_id: policyId,
      policy_name: policyName,
      verdict: 'blocked',
      hidden_fields: [],
      reason: 'Policy denies all external apps (no_apps).',
      via_future_action_expansion: false,
    };
  }

  const appRules = policy.apps || {};
  const rule = Object.prototype.hasOwnProperty.call(appRules, appSlug) ? appRules[appSlug] : null;

  if (mode === 'selected_apps' && (rule === null || rule === undefined)) {
    return {
      policy_id: policyId,
      policy_name: policyName,
      verdict: 'blocked',
      hidden_fields: [],
      reason: `App ${appSlug} is not in policy's selected apps.`,
      via_future_action_expansion: false,
    };
  }

  if (rule === null || rule === undefined) {
    return {
      policy_id: policyId,
      policy_name: policyName,
      verdict: 'allowed',
      hidden_fields: [],
      reason: 'Policy allows all apps with no guardrails.',
      via_future_action_expansion: Boolean(isNewConnectorAction),
    };
  }

  const allActionsOn = Boolean(rule.all_actions_enabled);
  const allowedActions = new Set<string>(
    (Array.isArray(rule.allowed_actions) ? rule.allowed_actions : []).map((a) => String(a)),
  );
  let viaExpansion = false;

  if (isNewConnectorAction) {
    if (allActionsOn) {
      viaExpansion = true;
    } else if (!allowedActions.has(actionId)) {
      return {
        policy_id: policyId,
        policy_name: policyName,
        verdict: 'blocked',
        hidden_fields: [],
        reason: `New connector action ${actionId} is not explicitly enabled.`,
        via_future_action_expansion: false,
      };
    }
  } else if (!allActionsOn && !allowedActions.has(actionId)) {
    return {
      policy_id: policyId,
      policy_name: policyName,
      verdict: 'blocked',
      hidden_fields: [],
      reason: `Action ${actionId} is disabled in this policy.`,
      via_future_action_expansion: false,
    };
  }

  const guardrails = rule.guardrails || {};
  const hiddenFields = (Array.isArray(guardrails.hidden_fields) ? guardrails.hidden_fields : [])
    .map((f) => String(f))
    .sort(pyStrCmp);

  if (actionType === 'read') {
    return {
      policy_id: policyId,
      policy_name: policyName,
      verdict: 'allowed',
      hidden_fields: hiddenFields,
      reason:
        hiddenFields.length > 0
          ? 'Read allowed with hidden fields: ' + hiddenFields.join(',')
          : 'Read allowed with no hidden fields.',
      via_future_action_expansion: viaExpansion,
    };
  }

  if (Boolean(guardrails.no_change_allowed)) {
    return {
      policy_id: policyId,
      policy_name: policyName,
      verdict: 'blocked',
      hidden_fields: hiddenFields,
      reason: 'Guardrail enforces no_change_allowed.',
      via_future_action_expansion: viaExpansion,
    };
  }

  if (actionType === 'delete' && Boolean(guardrails.block_deletes)) {
    return {
      policy_id: policyId,
      policy_name: policyName,
      verdict: 'blocked',
      hidden_fields: hiddenFields,
      reason: 'Guardrail blocks delete, archive, or empty operations.',
      via_future_action_expansion: viaExpansion,
    };
  }

  const changedFields = new Set<string>(Object.keys(payload));
  const neverChange = new Set<string>(
    (Array.isArray(guardrails.never_change_fields) ? guardrails.never_change_fields : []).map((f) =>
      String(f),
    ),
  );
  const forbiddenHits = Array.from(changedFields)
    .filter((k) => neverChange.has(k))
    .sort(pyStrCmp);
  if (forbiddenHits.length > 0) {
    return {
      policy_id: policyId,
      policy_name: policyName,
      verdict: 'blocked',
      hidden_fields: hiddenFields,
      reason: 'Guardrail forbids modifying fields: ' + forbiddenHits.join(','),
      via_future_action_expansion: viaExpansion,
    };
  }

  const onlyAllow = new Set<string>(
    (Array.isArray(guardrails.only_allow_fields) ? guardrails.only_allow_fields : []).map((f) =>
      String(f),
    ),
  );
  if (onlyAllow.size > 0) {
    const disallowedHits = Array.from(changedFields)
      .filter((k) => !onlyAllow.has(k))
      .sort(pyStrCmp);
    if (disallowedHits.length > 0) {
      return {
        policy_id: policyId,
        policy_name: policyName,
        verdict: 'blocked',
        hidden_fields: hiddenFields,
        reason: 'Only allowlisted fields may change; rejected: ' + disallowedHits.join(','),
        via_future_action_expansion: viaExpansion,
      };
    }
  }

  const confirmRules = guardrails.confirm_above || {};
  for (const fieldName of Object.keys(confirmRules).sort(pyStrCmp)) {
    const threshold = Number(confirmRules[fieldName]);
    const val = payload[fieldName];
    if (typeof val === 'number' && !Number.isNaN(val) && val > threshold) {
      const valStr = Number.isInteger(val) ? String(Math.trunc(val)) : String(val);
      const thrStr = Number.isInteger(threshold) ? String(Math.trunc(threshold)) : String(threshold);
      return {
        policy_id: policyId,
        policy_name: policyName,
        verdict: 'confirmation_needed',
        hidden_fields: hiddenFields,
        reason: `Field ${fieldName}=${valStr} exceeds confirmation threshold ${thrStr}.`,
        via_future_action_expansion: viaExpansion,
      };
    }
  }

  if (Boolean(guardrails.confirm_all_changes)) {
    return {
      policy_id: policyId,
      policy_name: policyName,
      verdict: 'confirmation_needed',
      hidden_fields: hiddenFields,
      reason: 'Guardrail requires member confirmation on every change.',
      via_future_action_expansion: viaExpansion,
    };
  }

  return {
    policy_id: policyId,
    policy_name: policyName,
    verdict: 'allowed',
    hidden_fields: hiddenFields,
    reason: 'Allowed by policy guardrails.',
    via_future_action_expansion: viaExpansion,
  };
}

export function evaluateMcpPolicies(req: McpPolicyEvalRequest): McpPolicyEvalResult {
  const userId = pyTruthyStr(req.user_id, '');
  const userGroups = new Set<string>(
    (Array.isArray(req.user_groups) ? req.user_groups : []).map((g) => String(g)),
  );
  const appSlug = pyTruthyStr(req.app_slug, '');
  const actionId = pyTruthyStr(req.action_id, '');
  const actionType = pyTruthyStr(req.action_type, 'read');
  const payload: Record<string, unknown> = req.payload ? { ...req.payload } : {};
  const recordFields: Record<string, unknown> = req.record_fields ? { ...req.record_fields } : {};
  const isNewAction = Boolean(req.is_new_connector_action);

  const defaultPolicy: McpPolicy = req.default_policy || {
    id: 'default',
    name: 'Default Policy',
    active: true,
    app_access: 'all_apps',
    apps: {},
  };
  const customPolicies: McpPolicy[] = Array.isArray(req.custom_policies)
    ? [...req.custom_policies]
    : [];

  const matchingCustom: McpPolicy[] = [];
  const inactiveMatchingCustom: McpPolicy[] = [];

  for (const p of customPolicies) {
    const pUsers = new Set<string>((Array.isArray(p.users) ? p.users : []).map((u) => String(u)));
    const pGroups = new Set<string>(
      (Array.isArray(p.groups) ? p.groups : []).map((g) => String(g)),
    );
    const applies = pUsers.has(userId) || Array.from(userGroups).some((g) => pGroups.has(g));
    if (!applies) continue;
    if (pyGetBoolDefaultTrue(p as unknown as Record<string, unknown>, 'active')) {
      matchingCustom.push(p);
    } else {
      inactiveMatchingCustom.push(p);
    }
  }

  const usedDefaultFallback = matchingCustom.length === 0;
  const evaluatedPolicies = (matchingCustom.length > 0 ? matchingCustom : [defaultPolicy]).sort(
    (a, b) => pyStrCmp(String(a.id), String(b.id)),
  );

  const verdicts = evaluatedPolicies.map((p) =>
    evalSinglePolicy(p, appSlug, actionId, actionType, payload, isNewAction),
  );

  let permissiveVerdict: McpVerdict = verdicts[0].verdict;
  let restrictiveVerdict: McpVerdict = verdicts[0].verdict;
  for (const v of verdicts) {
    if (VERDICT_PERMISSIVENESS[v.verdict] > VERDICT_PERMISSIVENESS[permissiveVerdict]) {
      permissiveVerdict = v.verdict;
    }
    if (VERDICT_PERMISSIVENESS[v.verdict] < VERDICT_PERMISSIVENESS[restrictiveVerdict]) {
      restrictiveVerdict = v.verdict;
    }
  }

  const allowingVerdicts = verdicts.filter((v) => v.verdict === 'allowed');
  let permissiveHidden: string[] = [];
  if (allowingVerdicts.length > 0) {
    let common = new Set<string>(allowingVerdicts[0].hidden_fields);
    for (let i = 1; i < allowingVerdicts.length; i += 1) {
      const nextSet = new Set<string>(allowingVerdicts[i].hidden_fields);
      common = new Set(Array.from(common).filter((f) => nextSet.has(f)));
    }
    permissiveHidden = Array.from(common).sort(pyStrCmp);
  }

  const unionHidden = new Set<string>();
  for (const v of verdicts) {
    for (const f of v.hidden_fields) {
      unionHidden.add(f);
    }
  }
  const failClosedHidden = Array.from(unionHidden).sort(pyStrCmp);

  const hazardsSet = new Set<string>();

  if (
    verdicts.length > 1 &&
    VERDICT_PERMISSIVENESS[permissiveVerdict] > VERDICT_PERMISSIVENESS[restrictiveVerdict]
  ) {
    hazardsSet.add('MOST_PERMISSIVE_OVERRIDE');
  }

  if (usedDefaultFallback && inactiveMatchingCustom.length > 0 && permissiveVerdict !== 'blocked') {
    const inactiveVerdicts = inactiveMatchingCustom.map((p) =>
      evalSinglePolicy(p, appSlug, actionId, actionType, payload, isNewAction),
    );
    if (
      inactiveVerdicts.some(
        (v) => VERDICT_PERMISSIVENESS[v.verdict] < VERDICT_PERMISSIVENESS[permissiveVerdict],
      )
    ) {
      hazardsSet.add('DEFAULT_POLICY_FALLBACK_ESCALATION');
    }
  }

  if (
    isNewAction &&
    verdicts.some((v) => v.via_future_action_expansion) &&
    permissiveVerdict === 'allowed'
  ) {
    hazardsSet.add('FUTURE_ACTION_EXPANSION');
  }

  if (actionType === 'read' && failClosedHidden.length > permissiveHidden.length) {
    hazardsSet.add('READ_SCRUB_NULLIFIED');
  }

  const failClosedHiddenSet = new Set(failClosedHidden);
  const permissiveHiddenSet = new Set(permissiveHidden);
  const freeTextLeaks: string[] = [];
  if (actionType === 'read' && failClosedHidden.length > 0) {
    for (const k of Object.keys(recordFields).sort(pyStrCmp)) {
      if (failClosedHiddenSet.has(k)) continue;
      const val = recordFields[k];
      if (typeof val === 'string' && FREE_TEXT_VALUE_LEAK_RE.test(val)) {
        freeTextLeaks.push(k);
      }
    }
    if (freeTextLeaks.length > 0) {
      hazardsSet.add('FREE_TEXT_VALUE_LEAK');
    }
  }
  const freeTextLeakSet = new Set(freeTextLeaks);

  const redactedRecordPermissive: Record<string, unknown> = {};
  const redactedRecordFailClosed: Record<string, unknown> = {};
  for (const k of Object.keys(recordFields).sort(pyStrCmp)) {
    redactedRecordPermissive[k] = permissiveHiddenSet.has(k)
      ? '[HIDDEN_BY_POLICY]'
      : recordFields[k];
    redactedRecordFailClosed[k] = failClosedHiddenSet.has(k)
      ? '[HIDDEN_BY_POLICY]'
      : freeTextLeakSet.has(k)
        ? '[REDACTED_FREE_TEXT_VALUE]'
        : recordFields[k];
  }

  const hazards = Array.from(hazardsSet).sort(pyStrCmp);

  return {
    user_id: userId,
    app_slug: appSlug,
    action_id: actionId,
    action_type: actionType,
    used_default_fallback: usedDefaultFallback,
    evaluated_policy_count: verdicts.length,
    per_policy_verdicts: verdicts,
    stacksync_verdict: permissiveVerdict,
    fail_closed_verdict: restrictiveVerdict,
    permissive_hidden_fields: permissiveHidden,
    fail_closed_hidden_fields: failClosedHidden,
    free_text_leak_fields: freeTextLeaks,
    redacted_record_permissive: redactedRecordPermissive,
    redacted_record_fail_closed: redactedRecordFailClosed,
    hazards,
    escalation_detected: hazards.length > 0,
  };
}

// ---------------------------------------------------------------------------
// 3. Two-Way Sync Issue Triage, Duplicate Pre-Check, Rate Limit & Delete Blast Radius
// ---------------------------------------------------------------------------

export function triageSyncIssue(issue: SyncIssueInput): SyncTriageResult {
  const statusCode = Math.trunc(Number(issue.status_code || 0));
  const errorCode = pyTruthyStr(issue.error_code, '').toUpperCase();
  const message = pyTruthyStr(issue.message, '');
  const msgL = message.toLowerCase();
  const action = pyTruthyStr(issue.action, 'update');
  const direction = pyTruthyStr(issue.direction, 'two_way');
  const syncStatus = pyTruthyStr(issue.sync_status, 'running');
  const alreadyIgnored = Boolean(issue.already_ignored);
  const subsequentEdit = Boolean(issue.subsequent_source_edit);

  const failedPayload: Record<string, unknown> = issue.failed_payload
    ? { ...issue.failed_payload }
    : {};
  const latestSource: Record<string, unknown> = issue.latest_source_record
    ? { ...issue.latest_source_record }
    : {};
  const destRecords: Record<string, unknown>[] = Array.isArray(issue.dest_existing_records)
    ? [...issue.dest_existing_records]
    : [];
  const matchKeys: string[] = Array.isArray(issue.match_keys)
    ? issue.match_keys.map((k) => String(k))
    : [];

  const heldDeletes = Math.trunc(Number(issue.delete_protection_held_count || 0));
  const cascadeChildren = Math.trunc(Number(issue.cascade_children_count || 0));

  const rl = issue.rate_limiter || {};
  const retryAfterS = Number(rl.retry_after_s || 0);
  const attempt = Math.max(1, Math.trunc(Number(issue.attempt || 1)));

  // 1. Classify error category
  let category: string;
  let autoRetry: boolean;
  if (
    statusCode === 429 ||
    msgL.includes('rate limit') ||
    msgL.includes('too many requests') ||
    errorCode === 'RATE_LIMIT' ||
    errorCode === 'REQUEST_LIMIT_EXCEEDED'
  ) {
    category = 'TRANSIENT_RATE_LIMIT';
    autoRetry = true;
  } else if (
    statusCode === 502 ||
    statusCode === 503 ||
    statusCode === 504 ||
    msgL.includes('bad gateway') ||
    msgL.includes('temporarily unavailable') ||
    errorCode === 'UNEXPECTED_ERROR'
  ) {
    category = 'TRANSIENT_UPSTREAM';
    autoRetry = true;
  } else if (
    msgL.includes('unable_to_lock_row') ||
    msgL.includes('deadlock') ||
    errorCode === 'UNABLE_TO_LOCK_ROW'
  ) {
    category = 'TRANSIENT_LOCK';
    autoRetry = true;
  } else if (
    statusCode === 401 ||
    statusCode === 403 ||
    msgL.includes('invalid_grant') ||
    msgL.includes('expired') ||
    msgL.includes('reauthorize') ||
    errorCode === 'OAUTH_EXPIRED'
  ) {
    category = 'AUTH_REAUTH_REQUIRED';
    autoRetry = false;
  } else if (
    (msgL.includes('column') &&
      (msgL.includes('does not exist') || msgL.includes('deleted') || msgL.includes('renamed'))) ||
    errorCode === 'SCHEMA_DRIFT'
  ) {
    category = 'SCHEMA_DRIFT_RENAME';
    autoRetry = false;
  } else if (
    msgL.includes('duplicate') ||
    errorCode === 'DUPLICATE_VALUE' ||
    errorCode === 'DUPLICATES_DETECTED'
  ) {
    category = 'DUPLICATE_CONFLICT';
    autoRetry = false;
  } else if (
    msgL.includes('required') ||
    msgL.includes('missing') ||
    msgL.includes('null value') ||
    errorCode === 'REQUIRED_FIELD_MISSING'
  ) {
    category = 'VALIDATION_MISSING_FIELD';
    autoRetry = false;
  } else {
    category = 'UNKNOWN_STRUCTURAL';
    autoRetry = false;
  }

  // 2. Latest-vs-failed delta
  const allKeys = Array.from(
    new Set<string>([...Object.keys(failedPayload), ...Object.keys(latestSource)]),
  ).sort(pyStrCmp);
  const latestVsFailedDiff: SyncFieldDiff[] = [];
  for (const k of allKeys) {
    const fv =
      Object.prototype.hasOwnProperty.call(failedPayload, k) && failedPayload[k] !== undefined
        ? failedPayload[k]
        : null;
    const lv =
      Object.prototype.hasOwnProperty.call(latestSource, k) && latestSource[k] !== undefined
        ? latestSource[k]
        : null;
    if (!deepEqual(fv, lv)) {
      latestVsFailedDiff.push({ field: k, failed_value: fv, latest_value: lv });
    }
  }

  // 3. Destination match-key duplicate pre-check
  const probeRecord = Object.keys(latestSource).length > 0 ? latestSource : failedPayload;
  const duplicateMatches: string[] = [];
  if (action === 'create' && matchKeys.length > 0 && destRecords.length > 0) {
    destRecords.forEach((rec, idx) => {
      const matched = matchKeys.every((k) => {
        const pv =
          Object.prototype.hasOwnProperty.call(probeRecord, k) ? probeRecord[k] : null;
        const rv = Object.prototype.hasOwnProperty.call(rec, k) ? rec[k] : null;
        return pv !== null && pv !== undefined && deepEqual(rv, pv);
      });
      if (matched) {
        const matchId = pyTruthyStr(rec.stacksync_record_id || rec.id, `dest_row_${idx}`);
        duplicateMatches.push(matchId);
      }
    });
  }
  duplicateMatches.sort(pyStrCmp);
  const duplicateRisk = duplicateMatches.length > 0;

  // 4. Stacksync direction rules
  let allowedResolutions: string[];
  if (direction === 'one_way_to_dest') {
    allowedResolutions = ['ignore', 'retry'];
  } else if (direction === 'one_way_to_source') {
    allowedResolutions = ['ignore', 'revert'];
  } else {
    allowedResolutions = ['ignore', 'retry', 'revert'];
  }

  // 5. Backoff calculation
  let backoffMs = 0;
  if (autoRetry) {
    const expMs = Math.min(60000, 1000 * Math.pow(2, attempt - 1));
    backoffMs = Math.trunc(Math.max(expMs, pyRound(retryAfterS * 1000)));
  }

  // 6. Warnings & recommended resolution
  const warningsSet = new Set<string>();
  if (syncStatus !== 'running') {
    warningsSet.add('SYNC_MUST_BE_RUNNING_BEFORE_RESOLVE');
  }
  if (duplicateRisk) {
    warningsSet.add('RETRY_WOULD_DUPLICATE_EXISTING_RECORD');
  }
  if (latestVsFailedDiff.length > 0) {
    warningsSet.add('RETRY_USES_LATEST_VALUES_NOT_FAILED_SNAPSHOT');
  }
  if (alreadyIgnored && action === 'create' && subsequentEdit) {
    warningsSet.add('IGNORED_CREATE_WILL_RESURRECT_ON_EDIT');
  }
  if (heldDeletes > 0) {
    warningsSet.add('DELETE_PROTECTION_FLUSH_BLAST_RADIUS');
  }

  let recRes: string;
  if (syncStatus !== 'running' && category === 'AUTH_REAUTH_REQUIRED') {
    recRes = 'reauthorize_then_resume';
  } else if (category === 'AUTH_REAUTH_REQUIRED') {
    recRes = 'reauthorize';
  } else if (category === 'SCHEMA_DRIFT_RENAME') {
    recRes = 'remap_schema_then_resume';
  } else if (duplicateRisk) {
    recRes = 'link_existing_or_revert';
  } else if (autoRetry && allowedResolutions.includes('retry')) {
    recRes = syncStatus !== 'running' ? 'resume_then_retry' : 'safe_retry_with_backoff';
  } else if (category === 'VALIDATION_MISSING_FIELD') {
    const missingFixed = latestVsFailedDiff.some(
      (d) =>
        (d.failed_value === null || d.failed_value === '') &&
        d.latest_value !== null &&
        d.latest_value !== '',
    );
    if (missingFixed && allowedResolutions.includes('retry')) {
      recRes = syncStatus !== 'running' ? 'resume_then_retry' : 'safe_retry_now';
    } else {
      recRes = 'fix_source_then_retry';
    }
  } else if (category === 'DUPLICATE_CONFLICT') {
    recRes = 'link_existing_or_revert';
  } else {
    recRes = 'manual_review';
  }

  return {
    category,
    auto_retry_eligible: autoRetry,
    backoff_ms: backoffMs,
    allowed_resolutions: allowedResolutions,
    recommended_resolution: recRes,
    duplicate_risk: duplicateRisk,
    duplicate_match_ids: duplicateMatches,
    latest_vs_failed_diff: latestVsFailedDiff,
    delete_protection_blast_radius: heldDeletes + cascadeChildren,
    warnings: Array.from(warningsSet).sort(pyStrCmp),
  };
}

// ---------------------------------------------------------------------------
// 4. Live OpenAPI 3.1, Registry Slug Drift & CDK URL Sanitizer Audit
// ---------------------------------------------------------------------------

const PY_SCHEME_CHARS = /^[A-Za-z][A-Za-z0-9+.-]*$/;
const PY_USES_NETLOC = new Set<string>([
  '',
  'ftp',
  'http',
  'gopher',
  'nntp',
  'telnet',
  'imap',
  'wais',
  'file',
  'mms',
  'https',
  'shttp',
  'snews',
  'prospero',
  'rtsp',
  'rtsps',
  'rtspu',
  'rsync',
  'svn',
  'svn+ssh',
  'sftp',
  'nfs',
  'git',
  'git+ssh',
  'ws',
  'wss',
  'itms-services',
]);

interface PyUrlSplitResult {
  scheme: string;
  netloc: string;
  path: string;
  query: string;
  fragment: string;
  hostname: string | null;
  port: number | null;
}

function pySplitNetloc(url: string, start: number): [string, string] {
  let delim = url.length;
  for (const ch of ['/', '?', '#']) {
    const wdelim = url.indexOf(ch, start);
    if (wdelim >= 0) {
      delim = Math.min(delim, wdelim);
    }
  }
  return [url.slice(start, delim), url.slice(delim)];
}

/**
 * Faithful port of CPython 3.12 `urllib.parse.urlsplit` + `.hostname` / `.port` properties.
 * Preserves default ports (`:443`, `:80`), exact paths (no trailing slash injection or `..` collapse),
 * IPv6 literals, custom schemes, and protocol-relative URLs.
 */
function pyUrlSplit(raw: string): PyUrlSplitResult {
  // CPython strips leading/trailing C0 control & space chars, and removes \t, \r, \n
  let url = raw.replace(/^[\x00-\x20]+|[\x00-\x20]+$/g, '').replace(/[\t\r\n]/g, '');
  let scheme = '';
  let netloc = '';
  let query = '';
  let fragment = '';

  const colonIdx = url.indexOf(':');
  if (colonIdx > 0) {
    const candidate = url.slice(0, colonIdx);
    if (PY_SCHEME_CHARS.test(candidate)) {
      scheme = candidate.toLowerCase();
      url = url.slice(colonIdx + 1);
    }
  }

  if (url.startsWith('//')) {
    const [nl, rest] = pySplitNetloc(url, 2);
    netloc = nl;
    url = rest;
    if (
      (netloc.includes('[') && !netloc.includes(']')) ||
      (netloc.includes(']') && !netloc.includes('['))
    ) {
      throw new Error('Invalid IPv6 URL');
    }
  }

  const hashIdx = url.indexOf('#');
  if (hashIdx >= 0) {
    fragment = url.slice(hashIdx + 1);
    url = url.slice(0, hashIdx);
  }

  const qIdx = url.indexOf('?');
  if (qIdx >= 0) {
    query = url.slice(qIdx + 1);
    url = url.slice(0, qIdx);
  }

  const path = url;

  // Compute .hostname and .port matching CPython _NetlocResultMixinBase
  let hostname: string | null = null;
  let port: number | null = null;

  if (netloc) {
    const atIdx = netloc.lastIndexOf('@');
    const hostinfo = atIdx >= 0 ? netloc.slice(atIdx + 1) : netloc;
    let hostPart: string;
    let portStr: string | null = null;

    if (hostinfo.startsWith('[')) {
      const closeBracket = hostinfo.indexOf(']');
      if (closeBracket < 0) {
        throw new Error('Invalid IPv6 URL');
      }
      hostPart = hostinfo.slice(1, closeBracket);
      const afterBracket = hostinfo.slice(closeBracket + 1);
      if (afterBracket.startsWith(':')) {
        portStr = afterBracket.slice(1);
      } else if (afterBracket.length > 0) {
        portStr = afterBracket;
      }
    } else {
      const pColon = hostinfo.indexOf(':');
      if (pColon >= 0) {
        hostPart = hostinfo.slice(0, pColon);
        portStr = hostinfo.slice(pColon + 1);
      } else {
        hostPart = hostinfo;
      }
    }

    hostname = hostPart ? hostPart.toLowerCase() : null;

    if (portStr !== null && portStr !== '') {
      if (/^[0-9]+$/.test(portStr)) {
        const parsedPort = Number.parseInt(portStr, 10);
        if (parsedPort >= 0 && parsedPort <= 65535) {
          port = parsedPort;
        } else {
          // ValueError in CPython parsed.port -> caught as null by sanitize_sentry_url
          port = null;
        }
      } else {
        // ValueError in CPython parsed.port -> caught as null by sanitize_sentry_url
        port = null;
      }
    }
  }

  return { scheme, netloc, path, query, fragment, hostname, port };
}

function pyUrlUnsplit(
  scheme: string,
  netloc: string,
  path: string,
  query: string,
  fragment: string,
): string {
  let url = path;
  if (netloc || (scheme && PY_USES_NETLOC.has(scheme) && !url.startsWith('//'))) {
    if (url && !url.startsWith('/')) {
      url = '/' + url;
    }
    url = '//' + (netloc || '') + url;
  }
  if (scheme) {
    url = scheme + ':' + url;
  }
  if (query) {
    url = url + '?' + query;
  }
  if (fragment) {
    url = url + '#' + fragment;
  }
  return url;
}

/**
 * Reference TypeScript port of the workflows-cdk sentry.py URL scrubber fix.
 * Strips userinfo (user:pass@), query string (?...), and fragment (#...).
 */
export function sanitizeSentryUrl(rawUrl: string): string {
  const text = rawUrl ? String(rawUrl) : '';
  if (!text) {
    return 'Unknown URL';
  }
  try {
    const parsed = pyUrlSplit(text);
    if (!parsed.scheme && !parsed.netloc) {
      return text.split('?')[0].split('#')[0];
    }
    let hostname = parsed.hostname || '';
    if (hostname.includes(':') && !hostname.startsWith('[')) {
      hostname = `[${hostname}]`;
    }
    const netloc = parsed.port !== null ? `${hostname}:${parsed.port}` : hostname;
    return pyUrlUnsplit(parsed.scheme, netloc, parsed.path, '', '');
  } catch {
    return text.split('?')[0].split('#')[0];
  }
}

export function auditOpenapiAndRegistries(snapshot: LiveAuditSnapshot): LiveAuditResult {
  const ops = Array.isArray(snapshot.operations) ? snapshot.operations : [];
  const conns = Array.isArray(snapshot.connectors_json) ? snapshot.connectors_json : [];
  const apps = Array.isArray(snapshot.skills_apps_json) ? snapshot.skills_apps_json : [];
  const slugConflicts = Array.isArray(snapshot.slug_conflicts) ? snapshot.slug_conflicts : [];
  const askProbe = snapshot.live_ask_api_probe || {};

  const regionOptionalBut404: string[] = [];
  const postMissingIdempotency: string[] = [];
  let opsMissing429 = 0;
  let opsMissing5xx = 0;
  let totalPosts = 0;

  for (const op of ops) {
    const oid = pyTruthyStr(op.operation_id, `${op.method}:${op.path}`);
    if (!op.has_429) opsMissing429 += 1;
    if (!op.has_5xx) opsMissing5xx += 1;
    if (String(op.method || '').toUpperCase() === 'POST') {
      totalPosts += 1;
      if (!op.has_idempotency_key) {
        postMissingIdempotency.push(oid);
      }
    }
    const rp = op.region_param;
    if (rp && typeof rp === 'object' && !Array.isArray(rp)) {
      const descL = pyTruthyStr(rp.description, '').toLowerCase();
      if (!rp.required && (descL.includes('required') || descL.includes('404'))) {
        regionOptionalBut404.push(oid);
      }
    }
  }

  const connSlugs = new Set<string>(
    conns.filter((c) => Object.prototype.hasOwnProperty.call(c, 'slug') && c.slug !== undefined).map((c) => String(c.slug)),
  );
  const appSlugs = new Set<string>(
    apps.filter((a) => Object.prototype.hasOwnProperty.call(a, 'slug') && a.slug !== undefined).map((a) => String(a.slug)),
  );

  const missingInApps = Array.from(connSlugs)
    .filter((s) => !appSlugs.has(s))
    .sort(pyStrCmp);
  const missingInConns = Array.from(appSlugs)
    .filter((s) => !connSlugs.has(s))
    .sort(pyStrCmp);

  const askContractViolation =
    Math.trunc(Number(askProbe.observed_http_status || 0)) === 500 &&
    Math.trunc(Number(askProbe.documented_unavailable_status || 503)) === 503;

  return {
    total_operations: ops.length,
    total_post_operations: totalPosts,
    region_optional_but_404_count: regionOptionalBut404.length,
    region_optional_but_404_ops: regionOptionalBut404.sort(pyStrCmp),
    post_missing_idempotency_count: postMissingIdempotency.length,
    post_missing_idempotency_ops: postMissingIdempotency.sort(pyStrCmp),
    ops_missing_429_count: opsMissing429,
    ops_missing_5xx_count: opsMissing5xx,
    connectors_json_count: connSlugs.size,
    skills_apps_json_count: appSlugs.size,
    slug_conflict_count: slugConflicts.length,
    missing_in_apps_json_count: missingInApps.length,
    missing_in_connectors_json_count: missingInConns.length,
    ask_api_contract_violation: askContractViolation,
  };
}

export function dispatchEvalCase(
  evalCase: EvalCase,
  liveSnapshot?: LiveAuditSnapshot | null,
): EvalDispatchResult {
  const engine = String(evalCase.engine);
  const inp = evalCase.input;
  let out: unknown;

  if (engine === 'genie') {
    out = auditGenieConfig(inp as unknown as GenieAuditPayload);
  } else if (engine === 'mcp_policy') {
    out = evaluateMcpPolicies(inp as unknown as McpPolicyEvalRequest);
  } else if (engine === 'sync_triage') {
    out = triageSyncIssue(inp as unknown as SyncIssueInput);
  } else if (engine === 'sentry_url') {
    out = { sanitized_url: sanitizeSentryUrl(String(inp.url ?? '')) };
  } else if (engine === 'live_audit') {
    const snap =
      inp.use_live_snapshot && liveSnapshot != null
        ? liveSnapshot
        : (inp as unknown as LiveAuditSnapshot);
    out = auditOpenapiAndRegistries(snap);
  } else {
    throw new Error(`Unknown eval engine: ${engine}`);
  }

  return { output: out, sha256: digestResult(out) };
}

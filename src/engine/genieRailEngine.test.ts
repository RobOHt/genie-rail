import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  auditGenieConfig,
  auditOpenapiAndRegistries,
  canonicalJson,
  digestResult,
  dispatchEvalCase,
  evaluateMcpPolicies,
  normalizeEvalBundle,
  sanitizeSentryUrl,
  sha256Hex,
  sha256Sync,
  triageSyncIssue,
  type LiveAuditSnapshot,
} from './genieRailEngine';
import rawLiveAuditData from '../data/liveAuditData.json';
import rawEvalCases from '../data/evalCases.json';
import { GENIE_PRESETS, MCP_PRESETS, SYNC_PRESETS } from '../data/scenarios';

const liveAuditData = rawLiveAuditData as unknown as LiveAuditSnapshot;
const evalCases = normalizeEvalBundle(rawEvalCases).cases;

describe('canonicalJson and SHA-256 parity primitives', () => {
  it('matches NIST SHA-256 test vectors synchronously and asynchronously', async () => {
    expect(sha256Sync('')).toBe(
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    );
    expect(sha256Sync('abc')).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );
    expect(await sha256Hex('abc')).toBe(sha256Sync('abc'));

    const longInput = 'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq';
    expect(sha256Sync(longInput)).toBe(
      '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1',
    );
    expect(await sha256Hex(longInput)).toBe(sha256Sync(longInput));
  });

  it('produces Python-compatible compact sorted-key canonical JSON', () => {
    const sample = {
      z: 1,
      a: [true, null, { b: 'café', a: 0 }],
      M: 'upper-before-lower',
    };
    expect(canonicalJson(sample)).toBe('{"M":"upper-before-lower","a":[true,null,{"a":0,"b":"café"}],"z":1}');
  });
});

describe('1. auditGenieConfig', () => {
  it('flags side-doors, unguarded mutating skills, and web_search exfiltration, then reaches 100 when closed', () => {
    const preset = GENIE_PRESETS[0].payload;
    const raw = auditGenieConfig(preset);
    const codes = raw.findings.map((f) => f.code);
    expect(codes).toContain('SIDE_DOOR_API_CALL_OPEN');
    expect(codes).toContain('SIDE_DOOR_CODE_EXECUTION_OPEN');
    expect(codes).toContain('SIDE_DOOR_BROWSER_SESSION_OPEN');
    expect(codes).toContain('SELF_SCHEDULING_ENABLED');
    expect(codes).toContain('WEB_SEARCH_EXFILTRATION_RISK');
    expect(codes).toContain('MUTATING_SKILL_ALWAYS_ALLOW');
    expect(raw.action_verdict?.outcome).toBe('AWAITING_APPROVAL');

    // Apply recommended closed toolset + guard all mutating skills
    const closed = auditGenieConfig({
      ...preset,
      tools: raw.recommended_tools,
      skills: preset.skills?.map((s) =>
        s.is_mutating ? { ...s, approval_policy: 'approval_required' } : s,
      ),
    });
    expect(closed.finding_count).toBe(0);
    expect(closed.safety_score).toBe(100);
  });

  it('detects genies_save trigger & skill wipes, raw secrets, and invalid region', () => {
    const res = auditGenieConfig({
      name: 'wipe-test',
      region: 'eu-west-1',
      master_prompt: 'Use key sk_live_98a7bc65de43 to call API',
      tools: {
        api_call: false,
        execute_browser: false,
        code_execution: false,
        stacksync_ocr: false,
        modify_scheduled_task: false,
        web_search: false,
      },
      skills: [{ id: 's1', enabled: true }],
      previous_skills: [{ id: 's1' }, { id: 's2' }],
      interfaces: [],
      previous_interfaces: [{ id: 'trig1', type: 'app_trigger' }, { id: 'sl1', type: 'slack' }],
    });

    const codes = res.findings.map((f) => f.code);
    expect(codes).toContain('RAW_SECRET_IN_INSTRUCTIONS');
    expect(codes).toContain('GENIES_SAVE_SKILL_WIPE');
    expect(codes).toContain('GENIES_SAVE_TRIGGER_WIPE');
    expect(codes).toContain('GENIES_SAVE_INTERFACE_WIPE');
    expect(codes).toContain('INVALID_REGION');
  });

  it('enforces runtime action gate immutability, idempotency, secret firewall, and status', () => {
    const base = structuredClone(GENIE_PRESETS[0].payload);

    // Approve once
    const approved = auditGenieConfig({
      ...base,
      proposed_action: { ...base.proposed_action, approval_decision: 'approve_once' },
    });
    expect(approved.action_verdict?.outcome).toBe('EXECUTED_AFTER_APPROVAL');

    // Reject
    const rejected = auditGenieConfig({
      ...base,
      proposed_action: { ...base.proposed_action, approval_decision: 'reject' },
    });
    expect(rejected.action_verdict?.outcome).toBe('CANCELLED_BY_REVIEWER');

    // Double decision immutable 409
    const immutable = auditGenieConfig({
      ...base,
      proposed_action: {
        ...base.proposed_action,
        prior_decision: 'approve_once',
        approval_decision: 'reject',
      },
    });
    expect(immutable.action_verdict?.outcome).toBe('REJECTED_ALREADY_DECIDED');

    // Idempotent replay
    const replay = auditGenieConfig({
      ...base,
      proposed_action: {
        ...base.proposed_action,
        approval_decision: 'approve_once',
        seen_idempotency_keys: ['idem_so_88412_hold_v1'],
      },
    });
    expect(replay.action_verdict?.outcome).toBe('DEDUPLICATED_IDEMPOTENT_REPLAY');

    // Raw secret in arguments
    const leaked = auditGenieConfig({
      ...base,
      proposed_action: {
        ...base.proposed_action,
        arguments: { auth: 'Bearer abcdef123456789' },
      },
    });
    expect(leaked.action_verdict?.outcome).toBe('BLOCKED_RAW_SECRET');
    expect(leaked.action_verdict?.secret_leaks).toEqual(['BEARER_TOKEN']);

    // Inactive Genie
    const inactive = auditGenieConfig({ ...base, status: 'inactive' });
    expect(inactive.action_verdict?.outcome).toBe('BLOCKED_INACTIVE_GENIE');
  });
});

describe('2. evaluateMcpPolicies', () => {
  it('detects MOST_PERMISSIVE_OVERRIDE on multi-group guardrail nullification', () => {
    const res = evaluateMcpPolicies(MCP_PRESETS[0].request);
    expect(res.stacksync_verdict).toBe('allowed');
    expect(res.fail_closed_verdict).toBe('blocked');
    expect(res.hazards).toContain('MOST_PERMISSIVE_OVERRIDE');
    expect(res.escalation_detected).toBe(true);
  });

  it('detects DEFAULT_POLICY_FALLBACK_ESCALATION when restrictive custom policy is paused', () => {
    const res = evaluateMcpPolicies(MCP_PRESETS[1].request);
    expect(res.used_default_fallback).toBe(true);
    expect(res.stacksync_verdict).toBe('allowed');
    expect(res.hazards).toContain('DEFAULT_POLICY_FALLBACK_ESCALATION');
  });

  it('detects FUTURE_ACTION_EXPANSION on newly shipped connector action', () => {
    const res = evaluateMcpPolicies(MCP_PRESETS[2].request);
    expect(res.stacksync_verdict).toBe('allowed');
    expect(res.fail_closed_verdict).toBe('blocked');
    expect(res.hazards).toContain('FUTURE_ACTION_EXPANSION');
    expect(res.hazards).toContain('MOST_PERMISSIVE_OVERRIDE');
  });

  it('detects READ_SCRUB_NULLIFIED and FREE_TEXT_VALUE_LEAK on read operations', () => {
    const res = evaluateMcpPolicies(MCP_PRESETS[3].request);
    expect(res.hazards).toContain('READ_SCRUB_NULLIFIED');
    expect(res.hazards).toContain('FREE_TEXT_VALUE_LEAK');
    expect(res.permissive_hidden_fields).toEqual(['margin_pct']);
    expect(res.fail_closed_hidden_fields).toEqual(['amount', 'margin_pct']);
    expect(res.free_text_leak_fields).toEqual(['deal_name', 'internal_notes']);
    expect(res.redacted_record_fail_closed.deal_name).toBe('[REDACTED_FREE_TEXT_VALUE]');
    expect(res.redacted_record_fail_closed.amount).toBe('[HIDDEN_BY_POLICY]');
    expect(res.redacted_record_permissive.amount).toBe(450000);
  });
});

describe('3. triageSyncIssue', () => {
  it('computes rate limit Retry-After backoff floor and latest-vs-failed delta', () => {
    const res = triageSyncIssue(SYNC_PRESETS[0].issue);
    expect(res.category).toBe('TRANSIENT_RATE_LIMIT');
    expect(res.auto_retry_eligible).toBe(true);
    expect(res.backoff_ms).toBe(12000);
    expect(res.recommended_resolution).toBe('safe_retry_with_backoff');
    expect(res.latest_vs_failed_diff).toEqual([
      { field: 'payment_terms', failed_value: 'Net 30', latest_value: 'Net 45' },
    ]);
    expect(res.warnings).toContain('RETRY_USES_LATEST_VALUES_NOT_FAILED_SNAPSHOT');
  });

  it('detects destination match-key duplicate collision on failed create', () => {
    const res = triageSyncIssue(SYNC_PRESETS[1].issue);
    expect(res.duplicate_risk).toBe(true);
    expect(res.duplicate_match_ids).toEqual(['003Dn000009XyZ1']);
    expect(res.recommended_resolution).toBe('link_existing_or_revert');
    expect(res.warnings).toContain('RETRY_WOULD_DUPLICATE_EXISTING_RECORD');
  });

  it('enforces schema drift, auth reauth, ignored resurrection, direction rules & delete blast radius', () => {
    const schema = triageSyncIssue(SYNC_PRESETS[2].issue);
    expect(schema.category).toBe('SCHEMA_DRIFT_RENAME');
    expect(schema.allowed_resolutions).toEqual(['ignore', 'retry']);
    expect(schema.recommended_resolution).toBe('remap_schema_then_resume');

    const auth = triageSyncIssue(SYNC_PRESETS[3].issue);
    expect(auth.category).toBe('AUTH_REAUTH_REQUIRED');
    expect(auth.recommended_resolution).toBe('reauthorize_then_resume');

    const resurrected = triageSyncIssue(SYNC_PRESETS[4].issue);
    expect(resurrected.category).toBe('VALIDATION_MISSING_FIELD');
    expect(resurrected.recommended_resolution).toBe('safe_retry_now');
    expect(resurrected.warnings).toContain('IGNORED_CREATE_WILL_RESURRECT_ON_EDIT');

    const blast = triageSyncIssue(SYNC_PRESETS[5].issue);
    expect(blast.allowed_resolutions).toEqual(['ignore', 'revert']);
    expect(blast.delete_protection_blast_radius).toBe(82);
    expect(blast.warnings).toContain('DELETE_PROTECTION_FLUSH_BLAST_RADIUS');
  });
});

describe('4. sanitizeSentryUrl (CPython urlsplit parity)', () => {
  const pythonReferencePairs: Array<[string, string]> = [
    ['', 'Unknown URL'],
    [
      'https://admin:pw@api.example.com:8443/v1/orders?key=1#access_token=abc',
      'https://api.example.com:8443/v1/orders',
    ],
    ['https://u:p@api.example.com:443/v1?x=1', 'https://api.example.com:443/v1'],
    ['https://api.example.com', 'https://api.example.com'],
    ['https://u:p@[2001:DB8::1]:9443/api?k=1#frag', 'https://[2001:db8::1]:9443/api'],
    ['https://[::1]/a/../b?x=1#y', 'https://[::1]/a/../b'],
    ['//user:pass@hooks.stacksync.com:8080/cb?tok=1#sec', '//hooks.stacksync.com:8080/cb'],
    ['/v1/syncs?api_key=123#frag', '/v1/syncs'],
    ['foo/bar?a=1#b', 'foo/bar'],
    ['https://u:p@api.example.com:99999/v1?a=1', 'https://api.example.com/v1'],
    ['https://u:p@api.example.com:abc/v1?a=1', 'https://api.example.com/v1'],
    ['https://u:p@api.example.com:/v1?a=1', 'https://api.example.com/v1'],
    ['https://u:p@api.example.com:0/v1?a=1', 'https://api.example.com:0/v1'],
    [
      'postgres://admin:secret@db.internal:5432/prod?sslmode=require',
      'postgres://db.internal:5432/prod',
    ],
    ['mailto:user@example.com?subject=hi#x', 'mailto:user@example.com'],
    ['HTTP://User:P@ss@API.Example.COM/Path?q=1#f', 'http://api.example.com/Path'],
    ['https://user@example.com/only-user?q=1', 'https://example.com/only-user'],
    ['https://[invalid-ipv6/path?a=1#b', 'https://[invalid-ipv6/path'],
    ['   https://u:p@example.com/trimmed?q=1  ', 'https://example.com/trimmed'],
    ['https://api.example.com/p#frag_only', 'https://api.example.com/p'],
    ['file:///etc/passwd?a=1#b', 'file:///etc/passwd'],
    ['ws://u:p@stream.example.com:80/ws?token=1', 'ws://stream.example.com:80/ws'],
  ];

  it('matches CPython urllib.parse.urlsplit across all 22 tricky URL edge cases', () => {
    for (const [raw, expected] of pythonReferencePairs) {
      expect(sanitizeSentryUrl(raw), `URL mismatch for: ${raw}`).toBe(expected);
    }
  });
});

describe('5. auditOpenapiAndRegistries on liveAuditData.json', () => {
  it('matches Python engine output and SHA-256 bit-for-bit', () => {
    const res = auditOpenapiAndRegistries(liveAuditData);
    expect(res.total_operations).toBe(131);
    expect(res.total_post_operations).toBe(45);
    expect(res.region_optional_but_404_count).toBe(7);
    expect(res.post_missing_idempotency_count).toBe(29);
    expect(res.ops_missing_429_count).toBe(131);
    expect(res.ops_missing_5xx_count).toBe(131);
    expect(res.connectors_json_count).toBe(83);
    expect(res.skills_apps_json_count).toBe(49);
    expect(res.slug_conflict_count).toBe(6);
    expect(res.missing_in_apps_json_count).toBe(45);
    expect(res.missing_in_connectors_json_count).toBe(11);
    expect(res.ask_api_contract_violation).toBe(true);
    expect(digestResult(res)).toBe(
      'c35b473d4603842e44b927b3afe5976f1615561cbe7057be65f8981b5f792a85',
    );
  });
});

describe('6. Cross-language Python SHA-256 parity vectors', () => {
  it('matches Python genie_rail_engine.py SHA-256 digests across genie, mcp_policy, and sync_triage', () => {
    expect(
      dispatchEvalCase({
        id: 'genie_full',
        engine: 'genie',
        input: {
          name: 'credit-guard',
          region: 'usnv',
          status: 'active',
          master_prompt: 'Review invoice credit exposure and use key sk_live_12345678',
          tools: {
            api_call: true,
            code_execution: true,
            execute_browser: true,
            modify_scheduled_task: true,
            web_search: true,
            stacksync_ocr: false,
          },
          skills: [
            {
              id: 'ns_hold',
              name: 'Hold',
              is_mutating: true,
              is_http_action: true,
              approval_policy: 'approval_required',
            },
            {
              id: 'sl_post',
              name: 'Post',
              is_mutating: true,
              approval_policy: 'always_allow',
            },
          ],
          previous_skills: [{ id: 'ns_hold' }, { id: 'sl_post' }, { id: 'dropped_skill' }],
          interfaces: [{ id: 'slack1', type: 'slack' }],
          previous_interfaces: [
            { id: 'slack1', type: 'slack' },
            { id: 'trig1', type: 'app_trigger' },
          ],
          resources: [
            { id: 'c1', type: 'connection' },
            { id: 'b1', type: 'browser_credential' },
          ],
          knowledge_bases: [{ id: 'kb1', contains_sensitive_data: true }],
          proposed_action: {
            skill_id: 'ns_hold',
            arguments: { amt: 500, nested: { z: 1, a: 2 } },
            approval_decision: 'none',
            prior_decision: 'none',
            idempotency_key: 'k1',
            seen_idempotency_keys: [],
          },
        },
      }).sha256,
    ).toBe('941495be9c0bd180259d9e1cb9c003addf8f5401b445921942d2145a3dc2accf');

    expect(
      dispatchEvalCase({
        id: 'mcp_full',
        engine: 'mcp_policy',
        input: {
          user_id: 'u1',
          user_groups: ['g_sales', 'g_fin'],
          app_slug: 'hubspot',
          action_id: 'get_deal',
          action_type: 'read',
          payload: { discount_pct: 25.5 },
          record_fields: {
            deal_name: 'Big Deal $450,000',
            amount: 450000,
            margin: 62,
            notes: 'SSN 123-45-6789',
          },
          is_new_connector_action: true,
          default_policy: { id: 'default', name: 'Default', app_access: 'all_apps', apps: {} },
          custom_policies: [
            {
              id: 'p1',
              name: 'Fin',
              active: true,
              app_access: 'selected_apps',
              groups: ['g_fin'],
              apps: {
                hubspot: {
                  all_actions_enabled: true,
                  guardrails: { hidden_fields: ['amount', 'margin'] },
                },
              },
            },
            {
              id: 'p2',
              name: 'Sales',
              active: true,
              app_access: 'selected_apps',
              groups: ['g_sales'],
              apps: {
                hubspot: {
                  all_actions_enabled: true,
                  guardrails: { hidden_fields: ['margin'] },
                },
              },
            },
          ],
        },
      }).sha256,
    ).toBe('9c82eede142e97986b7f1517a94f128a564d8feac88b587e441b2664a9fa8a0b');

    expect(
      dispatchEvalCase({
        id: 'mcp_confirm_threshold',
        engine: 'mcp_policy',
        input: {
          user_id: 'u2',
          user_groups: ['g_ops'],
          app_slug: 'salesforce',
          action_id: 'update_opp',
          action_type: 'write',
          payload: { discount_pct: 25.5, amount: 12000 },
          custom_policies: [
            {
              id: 'p_thr',
              name: 'Threshold',
              active: true,
              app_access: 'selected_apps',
              groups: ['g_ops'],
              apps: {
                salesforce: {
                  all_actions_enabled: true,
                  guardrails: { confirm_above: { amount: 10000, discount_pct: 20 } },
                },
              },
            },
          ],
        },
      }).sha256,
    ).toBe('52ee7538ebb1125117a1408f9b49c53b9548f62e85ffc5606c6866203b31001f');

    expect(
      dispatchEvalCase({
        id: 'sync_full',
        engine: 'sync_triage',
        input: {
          status_code: 429,
          error_code: 'RATE_LIMIT',
          message: 'Too many requests',
          action: 'create',
          direction: 'two_way',
          sync_status: 'paused_temporarily',
          already_ignored: true,
          subsequent_source_edit: true,
          failed_payload: { email: 'a@b.io', tier: null },
          latest_source_record: { email: 'a@b.io', tier: 'Ent' },
          dest_existing_records: [{ stacksync_record_id: 'sf_01', email: 'a@b.io' }],
          match_keys: ['email'],
          delete_protection_held_count: 5,
          cascade_children_count: 17,
          rate_limiter: { retry_after_s: 7.5 },
          attempt: 3,
        },
      }).sha256,
    ).toBe('b942a3fa59316cccd17ebcc6a38253fd1dc0edea79f37534f0d0caab8b75e6b2');
  });
});

describe('7. evalCases.json and evals/cases.json SHA-256 verification', () => {
  it('verifies every case in src/data/evalCases.json matches expected_sha256', () => {
    for (const evalCase of evalCases) {
      const result = dispatchEvalCase(evalCase, liveAuditData);
      if (evalCase.expected_sha256) {
        expect(result.sha256, `SHA-256 mismatch on src/data/evalCases.json case ${evalCase.id}`).toBe(
          evalCase.expected_sha256,
        );
      }
    }
  });

  it('verifies every case in evals/cases.json (if present) matches Python expected_sha256', () => {
    const repoCasesPath = resolve(process.cwd(), 'evals', 'cases.json');
    if (!existsSync(repoCasesPath)) return;
    const raw = JSON.parse(readFileSync(repoCasesPath, 'utf-8'));
    const diskCases = normalizeEvalBundle(raw).cases;
    expect(diskCases.length).toBeGreaterThan(0);
    for (const evalCase of diskCases) {
      const result = dispatchEvalCase(evalCase, liveAuditData);
      if (evalCase.expected_sha256) {
        expect(result.sha256, `SHA-256 mismatch on evals/cases.json case ${evalCase.id}`).toBe(
          evalCase.expected_sha256,
        );
      }
    }
  });
});

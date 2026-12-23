import type {
  GenieAuditPayload,
  McpPolicyEvalRequest,
  SyncIssueInput,
} from '../engine/genieRailEngine';

export interface GeniePreset {
  id: string;
  label: string;
  badge: string;
  summary: string;
  sourceDoc: string;
  payload: GenieAuditPayload;
}

export interface McpPreset {
  id: string;
  label: string;
  badge: string;
  summary: string;
  sourceDoc: string;
  request: McpPolicyEvalRequest;
}

export interface SyncPreset {
  id: string;
  label: string;
  badge: string;
  summary: string;
  sourceDoc: string;
  issue: SyncIssueInput;
}

// ---------------------------------------------------------------------------
// 3 stress setups, each named after a Stacksync example. They are NOT the documented setups:
// tools the examples turn off are on here, and credentials are added to the resources.
// src/data/documentedGenies.ts holds the examples as documented.
// ---------------------------------------------------------------------------

export const GENIE_PRESETS: GeniePreset[] = [
  {
    id: 'order-credit-review',
    label: 'Order Credit Review',
    badge: 'NetSuite + Salesforce + Credit KB',
    summary:
      'Stress setup. All six built-in tools are on, as on a new Genie, with NetSuite and Salesforce credentials in its resources. The documented example turns Browser sessions, API calls and Web search off.',
    sourceDoc: 'docs.stacksync.com/ai-agents/examples/order-credit-review',
    payload: {
      name: 'order-credit-review-genie',
      region: 'usnv',
      status: 'active',
      master_prompt:
        'When a new NetSuite Sales Order arrives via App Trigger, cross-check Salesforce Account credit limit, AR aging invoice balance, and the Credit Policy KB. Never bypass credit hold rules; invoke netsuite_apply_credit_hold for exposure above $25,000.',
      tools: {
        api_call: true,
        execute_browser: true,
        code_execution: true,
        stacksync_ocr: true,
        modify_scheduled_task: true,
        web_search: true,
      },
      skills: [
        {
          id: 'netsuite_get_sales_order',
          name: 'NetSuite: Get Sales Order',
          enabled: true,
          is_mutating: false,
          is_http_action: false,
          approval_policy: 'always_allow',
        },
        {
          id: 'salesforce_get_account_exposure',
          name: 'Salesforce: Get Account Exposure',
          enabled: true,
          is_mutating: false,
          is_http_action: false,
          approval_policy: 'always_allow',
        },
        {
          id: 'netsuite_apply_credit_hold',
          name: 'NetSuite: Apply Credit Hold',
          enabled: true,
          is_mutating: true,
          is_http_action: true,
          approval_policy: 'approval_required',
        },
        {
          id: 'slack_notify_credit_desk',
          name: 'Slack: Post #credit-review Summary',
          enabled: true,
          is_mutating: true,
          is_http_action: false,
          approval_policy: 'always_allow',
        },
      ],
      interfaces: [
        { id: 'trigger_netsuite_new_order', type: 'app_trigger', label: 'NetSuite New Sales Order Trigger' },
        { id: 'slack_credit_ops', type: 'slack', label: 'Slack #credit-ops' },
      ],
      previous_skills: [
        { id: 'netsuite_get_sales_order', name: 'NetSuite: Get Sales Order' },
        { id: 'salesforce_get_account_exposure', name: 'Salesforce: Get Account Exposure' },
        { id: 'netsuite_apply_credit_hold', name: 'NetSuite: Apply Credit Hold' },
        { id: 'slack_notify_credit_desk', name: 'Slack: Post #credit-review Summary' },
      ],
      previous_interfaces: [
        { id: 'trigger_netsuite_new_order', type: 'app_trigger', label: 'NetSuite New Sales Order Trigger' },
        { id: 'slack_credit_ops', type: 'slack', label: 'Slack #credit-ops' },
      ],
      resources: [
        { id: 'conn_netsuite_prod', name: 'NetSuite ERP Production', type: 'connection' },
        { id: 'conn_salesforce_prod', name: 'Salesforce CRM Production', type: 'connection' },
        { id: 'sec_credit_bureau', name: 'Dun & Bradstreet API Key', type: 'secret' },
        { id: 'cred_ns_portal', name: 'NetSuite Portal Browser Session', type: 'browser_credential' },
      ],
      knowledge_bases: [
        { id: 'kb_credit_policy', name: 'Global Credit Policy & Exposure Tiers', contains_sensitive_data: true },
      ],
      proposed_action: {
        skill_id: 'netsuite_apply_credit_hold',
        arguments: {
          sales_order_id: 'SO-2026-88412',
          customer_id: 'CUST-00491',
          exposure_usd: 48500,
          reason: 'AR invoice aging > 60d exceeds tier cap',
        },
        approval_decision: 'none',
        prior_decision: 'none',
        idempotency_key: 'idem_so_88412_hold_v1',
        seen_idempotency_keys: ['idem_so_88390_hold_v1'],
      },
    },
  },
  {
    id: 'month-end-reconciliation',
    label: 'Month-End Reconciliation',
    badge: 'Salesforce Bookings -> NetSuite JEs',
    summary:
      'Stress setup. API calls, Tasks and Web search are on, with credentials in its resources. The documented example turns all three off, along with Browser sessions.',
    sourceDoc: 'docs.stacksync.com/ai-agents/examples/month-end-reconciliation',
    payload: {
      name: 'month-end-recon-genie',
      region: 'besg',
      status: 'active',
      master_prompt:
        'At close of each accounting period, reconcile Closed-Won Salesforce revenue bookings against NetSuite invoice schedules, flag margin variance above 1.5%, and draft reversing journal entries for controller approval.',
      tools: {
        api_call: true,
        execute_browser: false,
        code_execution: true,
        stacksync_ocr: true,
        modify_scheduled_task: true,
        web_search: true,
      },
      skills: [
        {
          id: 'sf_query_closed_won_bookings',
          name: 'Salesforce: Query Closed-Won Bookings',
          enabled: true,
          is_mutating: false,
          is_http_action: false,
          approval_policy: 'always_allow',
        },
        {
          id: 'netsuite_list_gl_entries',
          name: 'NetSuite: List Period GL Entries',
          enabled: true,
          is_mutating: false,
          is_http_action: false,
          approval_policy: 'always_allow',
        },
        {
          id: 'netsuite_post_journal_entry',
          name: 'NetSuite: Post Reconciling Journal Entry',
          enabled: true,
          is_mutating: true,
          is_http_action: true,
          approval_policy: 'approval_required',
        },
      ],
      interfaces: [
        { id: 'trigger_period_close', type: 'app_trigger', label: 'Period Close Schedule Trigger' },
        { id: 'email_controller', type: 'email', label: 'controller-desk@acme.io' },
      ],
      previous_skills: [
        { id: 'sf_query_closed_won_bookings', name: 'Salesforce: Query Closed-Won Bookings' },
        { id: 'netsuite_list_gl_entries', name: 'NetSuite: List Period GL Entries' },
        { id: 'netsuite_post_journal_entry', name: 'NetSuite: Post Reconciling Journal Entry' },
      ],
      previous_interfaces: [
        { id: 'trigger_period_close', type: 'app_trigger', label: 'Period Close Schedule Trigger' },
        { id: 'email_controller', type: 'email', label: 'controller-desk@acme.io' },
      ],
      resources: [
        { id: 'conn_sf_revops', name: 'Salesforce RevOps', type: 'connection' },
        { id: 'conn_ns_gl', name: 'NetSuite General Ledger', type: 'connection' },
        { id: 'var_gl_subsidiary', name: 'EU Subsidiary ID', type: 'variable' },
      ],
      knowledge_bases: [
        { id: 'kb_asc606', name: 'ASC-606 Revenue Recognition Rules', contains_sensitive_data: true },
      ],
      proposed_action: {
        skill_id: 'netsuite_post_journal_entry',
        arguments: {
          period: '2026-12',
          subsidiary: 'EU-01',
          debit_account: '1200-AR-Unbilled',
          credit_account: '4100-SaaS-Revenue',
          amount_eur: 112400,
        },
        approval_decision: 'none',
        prior_decision: 'none',
        idempotency_key: 'idem_je_2026_12_eu01',
        seen_idempotency_keys: ['idem_je_2026_11_eu01'],
      },
    },
  },
  {
    id: 'escalation-triage',
    label: 'Escalation Triage',
    badge: 'Zendesk P1 + Slack + PagerDuty',
    summary:
      'Stress setup with a PagerDuty page that is my addition. The documented example has no PagerDuty, and turns Browser sessions, API calls, Code execution and Web search off.',
    sourceDoc: 'docs.stacksync.com/ai-agents/examples/escalation-triage',
    payload: {
      name: 'p1-escalation-triage-genie',
      region: 'usnv',
      status: 'active',
      master_prompt:
        'When a Zendesk ticket is tagged sev1-outage, fetch customer SLA tier and recent incident runbooks, open a Slack incident channel, and escalate to PagerDuty Primary On-Call after human confirmation.',
      tools: {
        api_call: true,
        execute_browser: false,
        code_execution: true,
        stacksync_ocr: false,
        modify_scheduled_task: false,
        web_search: false,
      },
      skills: [
        {
          id: 'zendesk_get_ticket_context',
          name: 'Zendesk: Get Ticket & Org SLA',
          enabled: true,
          is_mutating: false,
          is_http_action: false,
          approval_policy: 'always_allow',
        },
        {
          id: 'slack_create_incident_bridge',
          name: 'Slack: Open #inc-bridge Thread',
          enabled: true,
          is_mutating: true,
          is_http_action: false,
          approval_policy: 'always_allow',
        },
        {
          id: 'pagerduty_trigger_incident',
          name: 'PagerDuty: Page Primary On-Call',
          enabled: true,
          is_mutating: true,
          is_http_action: true,
          approval_policy: 'approval_required',
        },
      ],
      interfaces: [
        { id: 'trigger_zendesk_p1', type: 'app_trigger', label: 'Zendesk P1 Ticket Trigger' },
        { id: 'slack_sre_triage', type: 'slack', label: 'Slack #sre-triage' },
      ],
      previous_skills: [
        { id: 'zendesk_get_ticket_context', name: 'Zendesk: Get Ticket & Org SLA' },
        { id: 'slack_create_incident_bridge', name: 'Slack: Open #inc-bridge Thread' },
        { id: 'pagerduty_trigger_incident', name: 'PagerDuty: Page Primary On-Call' },
      ],
      previous_interfaces: [
        { id: 'trigger_zendesk_p1', type: 'app_trigger', label: 'Zendesk P1 Ticket Trigger' },
        { id: 'slack_sre_triage', type: 'slack', label: 'Slack #sre-triage' },
      ],
      resources: [
        { id: 'conn_zendesk', name: 'Zendesk Support Prod', type: 'connection' },
        { id: 'sec_pagerduty_routing', name: 'PagerDuty Events v2 Key', type: 'secret' },
      ],
      knowledge_bases: [
        { id: 'kb_sre_runbooks', name: 'SRE Incident Runbooks & SLA Matrix', contains_sensitive_data: false },
      ],
      proposed_action: {
        skill_id: 'pagerduty_trigger_incident',
        arguments: {
          service_id: 'P-SYNC-ENGINE',
          ticket_id: 'ZD-91044',
          severity: 'critical',
          summary: 'Enterprise sync latency > 180s on usnv cluster',
        },
        approval_decision: 'none',
        prior_decision: 'none',
        idempotency_key: 'idem_pd_zd91044',
        seen_idempotency_keys: [],
      },
    },
  },
];

// ---------------------------------------------------------------------------
// 4 MCP Gateway Policy Presets (from docs.stacksync.com/mcp/gateway-policies)
// ---------------------------------------------------------------------------

export const MCP_PRESETS: McpPreset[] = [
  {
    id: 'multi-group-nullification',
    label: 'Multi-Group Guardrail Nullification',
    badge: 'Sales Ops + Finance Read-Only',
    summary:
      'A user belongs to both Finance Read-Only (blocks writes & hides salary/margin) and Sales Ops (allows Salesforce writes). Under Stacksync most-permissive-wins, the write succeeds and guardrails vanish.',
    sourceDoc: 'docs.stacksync.com/mcp/gateway-policies#multiple-policies',
    request: {
      user_id: 'usr_maya_chen',
      user_groups: ['sales_ops', 'finance_readonly'],
      app_slug: 'salesforce',
      action_id: 'update_opportunity',
      action_type: 'write',
      payload: {
        stage: 'Closed Won',
        amount: 145000,
        discount_pct: 32,
      },
      record_fields: {
        opportunity_id: '006Dn000008Kp1Q',
        deal_name: 'GlobalBank Annual Platform License',
        amount: 145000,
        margin_pct: 68.4,
        owner: 'Maya Chen',
      },
      is_new_connector_action: false,
      default_policy: {
        id: 'default',
        name: 'Default Policy',
        active: true,
        app_access: 'all_apps',
        apps: {},
      },
      custom_policies: [
        {
          id: 'pol_finance_ro',
          name: 'Finance Read-Only Compliance',
          active: true,
          app_access: 'selected_apps',
          users: [],
          groups: ['finance_readonly'],
          apps: {
            salesforce: {
              all_actions_enabled: true,
              allowed_actions: [],
              guardrails: {
                no_change_allowed: true,
                never_change_fields: ['amount', 'discount_pct'],
                hidden_fields: ['margin_pct', 'amount'],
              },
            },
          },
        },
        {
          id: 'pol_sales_ops',
          name: 'Sales Ops Standard CRM',
          active: true,
          app_access: 'selected_apps',
          users: [],
          groups: ['sales_ops'],
          apps: {
            salesforce: {
              all_actions_enabled: false,
              allowed_actions: ['get_opportunity', 'update_opportunity'],
              guardrails: {
                block_deletes: true,
                confirm_above: { discount_pct: 40 },
                hidden_fields: [],
              },
            },
          },
        },
      ],
    },
  },
  {
    id: 'paused-policy-fallback',
    label: 'Paused Custom Policy -> Default Escalation',
    badge: 'Fallback to Default Policy',
    summary:
      'When an admin temporarily pauses the restrictive Support Tier-1 custom policy, matched users silently fall back to the workspace Default Policy (all_apps allowed with zero guardrails).',
    sourceDoc: 'docs.stacksync.com/mcp/gateway-policies#default-policy',
    request: {
      user_id: 'usr_devon_patel',
      user_groups: ['support_tier1'],
      app_slug: 'hubspot',
      action_id: 'delete_contact',
      action_type: 'delete',
      payload: {
        contact_id: 'hs_901223',
        reason: 'duplicate cleanup',
      },
      record_fields: {
        contact_id: 'hs_901223',
        email: 'cfo@enterprise-buyer.com',
        lifecycle_stage: 'customer',
      },
      is_new_connector_action: false,
      default_policy: {
        id: 'default',
        name: 'Default Policy',
        active: true,
        app_access: 'all_apps',
        apps: {},
      },
      custom_policies: [
        {
          id: 'pol_support_t1',
          name: 'Support Tier-1 Restricted',
          active: false,
          app_access: 'selected_apps',
          users: [],
          groups: ['support_tier1'],
          apps: {
            hubspot: {
              all_actions_enabled: false,
              allowed_actions: ['get_contact', 'update_contact'],
              guardrails: {
                block_deletes: true,
                only_allow_fields: ['notes', 'support_status'],
              },
            },
          },
        },
      ],
    },
  },
  {
    id: 'connector-future-action-expansion',
    label: 'Connector Upgrade Future-Action Expansion',
    badge: 'All-Actions-On Drift',
    summary:
      'Stacksync ships a brand-new bulk_export_customers action in the Stripe connector. Because the policy uses all_actions_enabled: true, the new high-impact action is automatically permitted without review.',
    sourceDoc: 'docs.stacksync.com/mcp/gateway-policies#actions',
    request: {
      user_id: 'usr_revops_bot',
      user_groups: ['revops_analysts'],
      app_slug: 'stripe',
      action_id: 'bulk_export_customers',
      action_type: 'write',
      payload: {
        include_payment_methods: true,
        destination_bucket: 's3://temp-export',
      },
      record_fields: {
        export_job_id: 'exp_9941',
        row_count: 42180,
      },
      is_new_connector_action: true,
      default_policy: {
        id: 'default',
        name: 'Default Policy',
        active: true,
        app_access: 'no_apps',
        apps: {},
      },
      custom_policies: [
        {
          id: 'pol_revops_stripe',
          name: 'RevOps Stripe Billing (All Actions)',
          active: true,
          app_access: 'selected_apps',
          users: [],
          groups: ['revops_analysts'],
          apps: {
            stripe: {
              all_actions_enabled: true,
              allowed_actions: [],
              guardrails: {
                block_deletes: true,
              },
            },
          },
        },
        {
          id: 'pol_sec_allowlist',
          name: 'Security Strict Action Allowlist',
          active: true,
          app_access: 'selected_apps',
          users: ['usr_revops_bot'],
          groups: [],
          apps: {
            stripe: {
              all_actions_enabled: false,
              allowed_actions: ['list_invoices', 'get_subscription'],
              guardrails: {
                confirm_all_changes: true,
              },
            },
          },
        },
      ],
    },
  },
  {
    id: 'read-side-free-text-leak',
    label: 'Read-Side Free-Text Value Leak',
    badge: '$450,000 in deal_name',
    summary:
      'Hidden-fields guardrail hides `amount` and `ssn`, but reps embed "$450,000" directly in `deal_name` and `123-45-6789` in `internal_notes`. Plus a second group policy omits `hidden_fields`, nullifying the scrub.',
    sourceDoc: 'docs.stacksync.com/mcp/gateway-policies#hidden-fields',
    request: {
      user_id: 'usr_sdr_alex',
      user_groups: ['sdr_team', 'sales_global'],
      app_slug: 'hubspot',
      action_id: 'get_deal',
      action_type: 'read',
      payload: {},
      record_fields: {
        deal_id: 'deal_88201',
        deal_name: 'Acme Renewal - $450,000 Multi-Year Enterprise',
        amount: 450000,
        margin_pct: 71.2,
        internal_notes: 'Executive guarantor SSN 123-45-6789 verified; target 120k Q4 upsell',
        stage: 'Contract Sent',
      },
      is_new_connector_action: false,
      default_policy: {
        id: 'default',
        name: 'Default Policy',
        active: true,
        app_access: 'no_apps',
        apps: {},
      },
      custom_policies: [
        {
          id: 'pol_sdr_hide_financials',
          name: 'SDR Hide Financials',
          active: true,
          app_access: 'selected_apps',
          users: [],
          groups: ['sdr_team'],
          apps: {
            hubspot: {
              all_actions_enabled: false,
              allowed_actions: ['get_deal', 'list_deals'],
              guardrails: {
                hidden_fields: ['amount', 'margin_pct'],
              },
            },
          },
        },
        {
          id: 'pol_sales_global_read',
          name: 'Sales Global CRM Read',
          active: true,
          app_access: 'selected_apps',
          users: [],
          groups: ['sales_global'],
          apps: {
            hubspot: {
              all_actions_enabled: false,
              allowed_actions: ['get_deal'],
              guardrails: {
                hidden_fields: ['margin_pct'],
              },
            },
          },
        },
      ],
    },
  },
];

// ---------------------------------------------------------------------------
// 6 Two-Way Sync Issue Presets (from docs.stacksync.com/two-way-sync/faq)
// ---------------------------------------------------------------------------

export const SYNC_PRESETS: SyncPreset[] = [
  {
    id: 'netsuite-429-rate-limit',
    label: 'NetSuite 429 Rate Limit',
    badge: 'Retry-After 12s',
    summary:
      'NetSuite RESTlet concurrency cap hit (HTTP 429) with Retry-After: 12s while sync is running. Safe for automated exponential backoff retry.',
    sourceDoc: 'docs.stacksync.com/two-way-sync/faq#rate-limits',
    issue: {
      status_code: 429,
      error_code: 'REQUEST_LIMIT_EXCEEDED',
      message: 'NetSuite API returned 429 Too Many Requests: concurrency limit reached for integration role.',
      action: 'update',
      direction: 'two_way',
      sync_status: 'running',
      already_ignored: false,
      subsequent_source_edit: false,
      failed_payload: {
        internal_id: 'NS-44901',
        credit_status: 'Approved',
        payment_terms: 'Net 30',
      },
      latest_source_record: {
        internal_id: 'NS-44901',
        credit_status: 'Approved',
        payment_terms: 'Net 45',
      },
      dest_existing_records: [],
      match_keys: ['internal_id'],
      delete_protection_held_count: 0,
      cascade_children_count: 0,
      rate_limiter: { retry_after_s: 12 },
      attempt: 3,
    },
  },
  {
    id: 'salesforce-failed-create-duplicate',
    label: 'Salesforce Failed Create — Duplicate Risk',
    badge: 'Destination Match-Key Collision',
    summary:
      'Original Postgres -> Salesforce contact create timed out, then an ops rep created the same email in Salesforce manually. Retrying the failed create without checking match keys creates a duplicate.',
    sourceDoc: 'docs.stacksync.com/two-way-sync/faq#resolving-issues',
    issue: {
      status_code: 503,
      error_code: 'UNEXPECTED_ERROR',
      message: 'Salesforce upstream temporarily unavailable during Contact INSERT.',
      action: 'create',
      direction: 'two_way',
      sync_status: 'running',
      already_ignored: false,
      subsequent_source_edit: false,
      failed_payload: {
        email: 'vp.finance@northwind.io',
        full_name: 'Elena Rostova',
        company: 'Northwind Logistics',
        tier: 'Enterprise',
      },
      latest_source_record: {
        email: 'vp.finance@northwind.io',
        full_name: 'Elena Rostova',
        company: 'Northwind Logistics Inc.',
        tier: 'Enterprise',
      },
      dest_existing_records: [
        {
          stacksync_record_id: '003Dn000009XyZ1',
          email: 'vp.finance@northwind.io',
          full_name: 'Elena Rostova',
        },
        {
          stacksync_record_id: '003Dn000009XyZ9',
          email: 'other@northwind.io',
          full_name: 'Marcus Vance',
        },
      ],
      match_keys: ['email'],
      delete_protection_held_count: 0,
      cascade_children_count: 0,
      rate_limiter: { retry_after_s: 0 },
      attempt: 2,
    },
  },
  {
    id: 'postgres-column-rename-drift',
    label: 'Postgres Column Rename Schema Drift',
    badge: 'Structural Schema Error',
    summary:
      'A database migration renamed `account_arr` to `annual_recurring_revenue` in PostgreSQL without updating the Stacksync field mapping. Auto-retry is futile until schema is remapped.',
    sourceDoc: 'docs.stacksync.com/two-way-sync/faq#schema-changes',
    issue: {
      status_code: 400,
      error_code: 'SCHEMA_DRIFT',
      message: 'ERROR: column "account_arr" of relation "crm_accounts" does not exist (renamed in migration 042).',
      action: 'update',
      direction: 'one_way_to_dest',
      sync_status: 'paused_temporarily',
      already_ignored: false,
      subsequent_source_edit: false,
      failed_payload: {
        account_id: 'acc_7781',
        account_arr: 240000,
        region: 'EMEA',
      },
      latest_source_record: {
        account_id: 'acc_7781',
        account_arr: 240000,
        region: 'EMEA',
      },
      dest_existing_records: [],
      match_keys: ['account_id'],
      delete_protection_held_count: 0,
      cascade_children_count: 0,
      rate_limiter: { retry_after_s: 0 },
      attempt: 1,
    },
  },
  {
    id: 'hubspot-oauth-expired',
    label: 'HubSpot OAuth Token Expired',
    badge: 'Sync Paused · 401',
    summary:
      'HubSpot OAuth refresh token was revoked during an admin security rotation. Sync is paused_temporarily; operator must reauthorize before resuming.',
    sourceDoc: 'docs.stacksync.com/two-way-sync/faq#oauth-reauthorize',
    issue: {
      status_code: 401,
      error_code: 'OAUTH_EXPIRED',
      message: 'HubSpot OAuth error: invalid_grant — refresh token expired; please reauthorize connection.',
      action: 'update',
      direction: 'two_way',
      sync_status: 'paused_temporarily',
      already_ignored: false,
      subsequent_source_edit: false,
      failed_payload: {
        deal_id: 'hs_deal_5512',
        stage: 'Closed Won',
      },
      latest_source_record: {
        deal_id: 'hs_deal_5512',
        stage: 'Closed Won',
      },
      dest_existing_records: [],
      match_keys: ['deal_id'],
      delete_protection_held_count: 0,
      cascade_children_count: 0,
      rate_limiter: { retry_after_s: 0 },
      attempt: 1,
    },
  },
  {
    id: 'ignored-create-resurrected',
    label: 'Ignored Failed Create Resurrected',
    badge: 'Subsequent Edit Resurrection',
    summary:
      'A failed Contact create (missing required `last_name`) was marked Ignored. Later, an upstream edit filled `last_name`, resurrecting the create into the sync queue with latest values.',
    sourceDoc: 'docs.stacksync.com/two-way-sync/faq#ignore-behavior',
    issue: {
      status_code: 422,
      error_code: 'REQUIRED_FIELD_MISSING',
      message: 'Salesforce REQUIRED_FIELD_MISSING: Required fields are missing: [LastName]',
      action: 'create',
      direction: 'two_way',
      sync_status: 'running',
      already_ignored: true,
      subsequent_source_edit: true,
      failed_payload: {
        email: 'ops@helios.dev',
        first_name: 'Sora',
        last_name: null,
        phone: '+1-415-555-0192',
      },
      latest_source_record: {
        email: 'ops@helios.dev',
        first_name: 'Sora',
        last_name: 'Takahashi',
        phone: '+1-415-555-0192',
      },
      dest_existing_records: [],
      match_keys: ['email'],
      delete_protection_held_count: 0,
      cascade_children_count: 0,
      rate_limiter: { retry_after_s: 0 },
      attempt: 1,
    },
  },
  {
    id: 'delete-protection-blast-radius',
    label: 'Delete Protection Flush Blast Radius',
    badge: '14 Parents + 68 Cascade Children',
    summary:
      'Delete Protection intercepted 14 Account deletions in Postgres; flushing held deletes triggers ON DELETE CASCADE across 68 child Invoices and Line Items (total blast radius: 82 rows).',
    sourceDoc: 'docs.stacksync.com/two-way-sync/delete-protection',
    issue: {
      status_code: 409,
      error_code: 'UNABLE_TO_LOCK_ROW',
      message: 'Row lock contention during protected delete queue verification (UNABLE_TO_LOCK_ROW).',
      action: 'delete',
      direction: 'one_way_to_source',
      sync_status: 'paused_temporarily',
      already_ignored: false,
      subsequent_source_edit: false,
      failed_payload: {
        account_id: 'acc_batch_cleanup_014',
        status: 'pending_delete_hold',
      },
      latest_source_record: {
        account_id: 'acc_batch_cleanup_014',
        status: 'pending_delete_hold',
      },
      dest_existing_records: [],
      match_keys: ['account_id'],
      delete_protection_held_count: 14,
      cascade_children_count: 68,
      rate_limiter: { retry_after_s: 4 },
      attempt: 2,
    },
  },
];

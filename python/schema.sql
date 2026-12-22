-- GenieRail Production PostgreSQL 16 Schema
-- Mirrors Stacksync Genies, MCP Gateway Policies, Two-Way Sync Issues, and Idempotency architecture.
-- Requires PostgreSQL 16+ (uses built-in gen_random_uuid()).

BEGIN;

-- ---------------------------------------------------------------------------
-- 1. Genie Configurations
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS genie_configs (
    genie_id        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id    UUID NOT NULL,
    name            TEXT NOT NULL CHECK (length(trim(name)) > 0),
    region          TEXT NOT NULL CHECK (region IN ('usnv', 'besg')),
    status          TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'inactive')),
    tools           JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(tools) = 'object'),
    skills          JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(skills) = 'array'),
    interfaces      JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(interfaces) = 'array'),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_genie_configs_workspace_region_status
    ON genie_configs (workspace_id, region, status);

CREATE INDEX IF NOT EXISTS idx_genie_configs_keyset
    ON genie_configs (updated_at, genie_id);

-- ---------------------------------------------------------------------------
-- 2. Genie Human-in-the-Loop Approvals (Immutable Final Decisions)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS genie_approvals (
    approval_id     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    genie_id        UUID NOT NULL REFERENCES genie_configs(genie_id) ON DELETE CASCADE,
    conversation_id TEXT NOT NULL CHECK (length(trim(conversation_id)) > 0),
    skill_id        TEXT NOT NULL CHECK (length(trim(skill_id)) > 0),
    payload_hash    TEXT NOT NULL CHECK (payload_hash ~ '^[0-9a-f]{64}$'),
    status          TEXT NOT NULL DEFAULT 'awaiting_approval'
                        CHECK (status IN ('awaiting_approval', 'approved', 'rejected')),
    decided_by      TEXT,
    decided_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT chk_genie_approvals_decision_consistency CHECK (
        (status = 'awaiting_approval' AND decided_by IS NULL AND decided_at IS NULL)
        OR
        (status IN ('approved', 'rejected') AND decided_by IS NOT NULL AND length(trim(decided_by)) > 0 AND decided_at IS NOT NULL)
    )
);

CREATE OR REPLACE FUNCTION enforce_genie_approval_immutability()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF OLD.status IN ('approved', 'rejected') THEN
        RAISE EXCEPTION 'Genie approval % is immutable once finalized as %', OLD.approval_id, OLD.status
            USING ERRCODE = 'check_violation';
    END IF;

    IF NEW.genie_id IS DISTINCT FROM OLD.genie_id
       OR NEW.conversation_id IS DISTINCT FROM OLD.conversation_id
       OR NEW.skill_id IS DISTINCT FROM OLD.skill_id
       OR NEW.payload_hash IS DISTINCT FROM OLD.payload_hash THEN
        RAISE EXCEPTION 'Genie approval % immutable context fields cannot be altered', OLD.approval_id
            USING ERRCODE = 'check_violation';
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_genie_approvals_immutable ON genie_approvals;
CREATE TRIGGER trg_genie_approvals_immutable
    BEFORE UPDATE ON genie_approvals
    FOR EACH ROW
    EXECUTE FUNCTION enforce_genie_approval_immutability();

CREATE INDEX IF NOT EXISTS idx_genie_approvals_genie_status
    ON genie_approvals (genie_id, status, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_genie_approvals_pending_conv
    ON genie_approvals (conversation_id, created_at DESC)
    WHERE status = 'awaiting_approval';

-- ---------------------------------------------------------------------------
-- 3. MCP Gateway Policy Verdicts & Escalation Audit Log
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS mcp_policy_verdicts (
    verdict_id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id        UUID NOT NULL,
    user_id             TEXT NOT NULL CHECK (length(trim(user_id)) > 0),
    app_slug            TEXT NOT NULL CHECK (length(trim(app_slug)) > 0),
    action_id           TEXT NOT NULL CHECK (length(trim(action_id)) > 0),
    stacksync_verdict   TEXT NOT NULL CHECK (stacksync_verdict IN ('allowed', 'confirmation_needed', 'blocked')),
    fail_closed_verdict TEXT NOT NULL CHECK (fail_closed_verdict IN ('allowed', 'confirmation_needed', 'blocked')),
    escalation_detected BOOLEAN NOT NULL DEFAULT FALSE,
    hazards             TEXT[] NOT NULL DEFAULT '{}'::text[],
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_mcp_policy_verdicts_workspace_keyset
    ON mcp_policy_verdicts (workspace_id, created_at DESC, verdict_id);

CREATE INDEX IF NOT EXISTS idx_mcp_policy_verdicts_escalations
    ON mcp_policy_verdicts (workspace_id, app_slug, created_at DESC)
    WHERE escalation_detected = TRUE;

CREATE INDEX IF NOT EXISTS idx_mcp_policy_verdicts_hazards_gin
    ON mcp_policy_verdicts USING GIN (hazards);

-- ---------------------------------------------------------------------------
-- 4. Two-Way Sync Records & Match-Key Registry
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS sync_records (
    stacksync_record_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    source_app          TEXT NOT NULL CHECK (length(trim(source_app)) > 0),
    dest_app            TEXT NOT NULL CHECK (length(trim(dest_app)) > 0),
    table_name          TEXT NOT NULL CHECK (length(trim(table_name)) > 0),
    match_key_hash      TEXT NOT NULL CHECK (match_key_hash ~ '^[0-9a-f]{64}$'),
    payload             JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(payload) = 'object'),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_sync_records_dest_match
    ON sync_records (dest_app, table_name, match_key_hash);

CREATE INDEX IF NOT EXISTS idx_sync_records_keyset
    ON sync_records (updated_at, stacksync_record_id);

-- ---------------------------------------------------------------------------
-- 5. Two-Way Sync Issues Queue (with Cascade Delete & Keyset Pagination)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS sync_issues (
    issue_id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    sync_id             UUID NOT NULL,
    stacksync_record_id UUID NOT NULL REFERENCES sync_records(stacksync_record_id) ON DELETE CASCADE,
    action              TEXT NOT NULL CHECK (action IN ('create', 'update', 'delete')),
    category            TEXT NOT NULL CHECK (length(trim(category)) > 0),
    failed_payload      JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(failed_payload) = 'object'),
    status              TEXT NOT NULL DEFAULT 'open'
                            CHECK (status IN ('open', 'retrying', 'resolved', 'reverted', 'ignored')),
    ignore_tombstone    BOOLEAN NOT NULL DEFAULT FALSE,
    attempt             INT NOT NULL DEFAULT 1 CHECK (attempt >= 1),
    next_retry_at       TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Keyset pagination index for deterministic cursor scans
CREATE INDEX IF NOT EXISTS idx_sync_issues_keyset
    ON sync_issues (updated_at, issue_id);

CREATE INDEX IF NOT EXISTS idx_sync_issues_sync_status_retry
    ON sync_issues (sync_id, status, next_retry_at)
    WHERE status IN ('open', 'retrying');

CREATE INDEX IF NOT EXISTS idx_sync_issues_record_tombstone
    ON sync_issues (stacksync_record_id, ignore_tombstone);

-- ---------------------------------------------------------------------------
-- 6. Mutating Endpoint Idempotency Keys
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS sync_idempotency_keys (
    workspace_id    UUID NOT NULL,
    idempotency_key TEXT NOT NULL CHECK (length(trim(idempotency_key)) > 0),
    operation_id    TEXT NOT NULL CHECK (length(trim(operation_id)) > 0),
    response_hash   TEXT NOT NULL CHECK (response_hash ~ '^[0-9a-f]{64}$'),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_sync_idempotency_keys_created
    ON sync_idempotency_keys (created_at);

COMMIT;

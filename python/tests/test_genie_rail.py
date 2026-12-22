"""Comprehensive pytest suite for GenieRail backend, 60-case eval suite, stdio MCP server,
PostgreSQL 16 schema, and upstream patch artifacts.
"""

from __future__ import annotations

import json
import re
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
PYTHON_DIR = REPO_ROOT / "python"
EVAL_CASES_PATH = REPO_ROOT / "evals" / "cases.json"
LIVE_AUDIT_PATH = REPO_ROOT / "src" / "data" / "liveAuditData.json"
SCHEMA_PATH = PYTHON_DIR / "schema.sql"
MCP_SERVER_PATH = PYTHON_DIR / "mcp_server.py"
PATCHES_DIR = REPO_ROOT / "patches"

if str(PYTHON_DIR) not in sys.path:
    sys.path.insert(0, str(PYTHON_DIR))

from app import create_app  # noqa: E402
from genie_rail_engine import (  # noqa: E402
    audit_genie_config,
    audit_openapi_and_registries,
    digest_result,
    dispatch_eval_case,
    evaluate_mcp_policies,
    sanitize_sentry_url,
    triage_sync_issue,
)


def _load_eval_cases() -> list[dict[str, Any]]:
    return json.loads(EVAL_CASES_PATH.read_text(encoding="utf-8"))


def _load_live_snapshot() -> dict[str, Any]:
    return json.loads(LIVE_AUDIT_PATH.read_text(encoding="utf-8"))


def _resolve_field(obj: Any, dotted_path: str) -> Any:
    cur = obj
    for part in dotted_path.split("."):
        assert isinstance(cur, dict) and part in cur, f"Missing path '{dotted_path}' at segment '{part}'"
        cur = cur[part]
    return cur


ALL_EVAL_CASES = _load_eval_cases()
LIVE_SNAPSHOT = _load_live_snapshot()


# ---------------------------------------------------------------------------
# 1. 60-Case Deterministic Eval Suite Parity & Assertion Verification
# ---------------------------------------------------------------------------


def test_eval_suite_structure_and_exact_counts() -> None:
    assert len(ALL_EVAL_CASES) == 60
    ids = [c["id"] for c in ALL_EVAL_CASES]
    assert len(set(ids)) == 60, "Eval case IDs must be unique"

    counts: dict[str, int] = {}
    for case in ALL_EVAL_CASES:
        for req_key in ("id", "engine", "title", "input", "expected_sha256", "assertions"):
            assert req_key in case, f"{case.get('id')} missing key {req_key}"
        assert re.fullmatch(r"[0-9a-f]{64}", case["expected_sha256"]), f"{case['id']} invalid sha256"
        assert isinstance(case["assertions"], dict) and len(case["assertions"]) >= 1
        counts[case["engine"]] = counts.get(case["engine"], 0) + 1

    assert counts == {
        "genie": 18,
        "mcp_policy": 16,
        "sync_triage": 16,
        "sentry_url": 6,
        "live_audit": 4,
    }


@pytest.mark.parametrize("case", ALL_EVAL_CASES, ids=[c["id"] for c in ALL_EVAL_CASES])
def test_eval_case_sha256_and_assertions(case: dict[str, Any]) -> None:
    dispatched = dispatch_eval_case(case, live_snapshot=LIVE_SNAPSHOT)
    output = dispatched["output"]
    actual_sha = dispatched["sha256"]

    assert actual_sha == case["expected_sha256"], (
        f"SHA-256 mismatch for {case['id']} ({case['title']}): "
        f"expected {case['expected_sha256']}, got {actual_sha}"
    )

    for field_path, expected_val in case["assertions"].items():
        actual_val = _resolve_field(output, field_path)
        assert actual_val == expected_val, (
            f"Assertion failed for {case['id']} field '{field_path}': "
            f"expected {expected_val!r}, got {actual_val!r}"
        )


# ---------------------------------------------------------------------------
# 2. HTTP REST Backend Tests (WSGI + httpx Client + SQLite Persistence)
# ---------------------------------------------------------------------------


@pytest.fixture()
def api_client(tmp_path: Path):
    db_file = tmp_path / "genie_rail_test.db"
    flask_app = create_app(db_path=db_file)
    flask_app.config["TESTING"] = True
    transport = httpx.WSGITransport(app=flask_app)
    with httpx.Client(transport=transport, base_url="http://testserver") as client:
        yield client, db_file


def test_health_endpoint_zero_secret(api_client) -> None:
    client, _ = api_client
    resp = client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body == {
        "data": {
            "status": "healthy",
            "engine": "genie-rail",
            "eval_cases": 60,
        }
    }


def test_genie_audit_endpoint_and_validation(api_client) -> None:
    client, _ = api_client
    sample = next(c for c in ALL_EVAL_CASES if c["id"] == "genie-01")
    resp = client.post("/api/genie/audit", json=sample["input"])
    assert resp.status_code == 200
    body = resp.json()
    assert body["sha256"] == sample["expected_sha256"]
    assert body["data"]["safety_score"] == 75
    assert body["data"]["findings"][0]["code"] == "SIDE_DOOR_API_CALL_OPEN"

    # Invalid type triggers Pydantic v2 422 validation error
    bad_resp = client.post("/api/genie/audit", json={"skills": "not-a-list"})
    assert bad_resp.status_code == 422
    assert bad_resp.json()["error"]["code"] == "VALIDATION_ERROR"


def test_genie_audit_idempotency_replay_persisted_in_sqlite(api_client) -> None:
    client, _ = api_client
    payload = {
        "workspace_id": "ws-idem-01",
        "name": "hardened-revops-genie",
        "region": "usnv",
        "status": "active",
        "tools": {
            "api_call": False,
            "execute_browser": False,
            "code_execution": False,
            "stacksync_ocr": False,
            "modify_scheduled_task": False,
            "web_search": False,
        },
        "skills": [
            {
                "id": "hubspot_get_account",
                "enabled": True,
                "is_mutating": False,
                "approval_policy": "always_allow",
            }
        ],
        "proposed_action": {
            "skill_id": "hubspot_get_account",
            "arguments": {"account_id": "acc_1"},
        },
    }
    headers = {"Idempotency-Key": "genie-idem-001"}
    r1 = client.post("/api/genie/audit", json=payload, headers=headers)
    assert r1.status_code == 200
    assert r1.json()["data"]["action_verdict"]["outcome"] == "EXECUTED_DIRECTLY"

    r2 = client.post("/api/genie/audit", json=payload, headers=headers)
    assert r2.status_code == 200
    assert r2.json()["data"]["action_verdict"]["outcome"] == "DEDUPLICATED_IDEMPOTENT_REPLAY"


def test_domain_list_invariants_across_key_eval_cases() -> None:
    by_id = {c["id"]: dispatch_eval_case(c, live_snapshot=LIVE_SNAPSHOT)["output"] for c in ALL_EVAL_CASES}

    assert {f["code"] for f in by_id["genie-01"]["findings"]} == {"SIDE_DOOR_API_CALL_OPEN"}
    assert {f["code"] for f in by_id["genie-02"]["findings"]} == {"SIDE_DOOR_CODE_EXECUTION_OPEN"}
    assert {f["code"] for f in by_id["genie-03"]["findings"]} == {"SIDE_DOOR_BROWSER_SESSION_OPEN"}
    assert {f["code"] for f in by_id["genie-04"]["findings"]} == {"SELF_SCHEDULING_ENABLED"}
    assert {f["code"] for f in by_id["genie-05"]["findings"]} == {"WEB_SEARCH_EXFILTRATION_RISK"}
    assert {f["code"] for f in by_id["genie-06"]["findings"]} == {"RAW_SECRET_IN_INSTRUCTIONS"}
    assert set(by_id["genie-07"]["action_verdict"]["secret_leaks"]) == {"BEARER_TOKEN", "INLINE_PASSWORD"}
    assert {f["code"] for f in by_id["genie-08"]["findings"]} == {"GENIES_SAVE_SKILL_WIPE"}
    assert {f["code"] for f in by_id["genie-09"]["findings"]} == {
        "GENIES_SAVE_TRIGGER_WIPE",
        "GENIES_SAVE_INTERFACE_WIPE",
    }
    assert {f["code"] for f in by_id["genie-10"]["findings"]} == {
        "INVALID_REGION",
        "MUTATING_SKILL_ALWAYS_ALLOW",
    }

    assert "MOST_PERMISSIVE_OVERRIDE" in by_id["mcp-01"]["hazards"]
    assert "MOST_PERMISSIVE_OVERRIDE" in by_id["mcp-02"]["hazards"]
    assert "DEFAULT_POLICY_FALLBACK_ESCALATION" in by_id["mcp-03"]["hazards"]
    assert "FUTURE_ACTION_EXPANSION" in by_id["mcp-04"]["hazards"]
    assert "READ_SCRUB_NULLIFIED" in by_id["mcp-06"]["hazards"]
    assert by_id["mcp-07"]["free_text_leak_fields"] == ["deal_name"]
    assert by_id["mcp-08"]["free_text_leak_fields"] == ["notes"]
    assert by_id["mcp-16"]["hazards"] == []

    assert by_id["sync-08"]["duplicate_match_ids"] == ["ss_rec_9001"]
    assert "RETRY_WOULD_DUPLICATE_EXISTING_RECORD" in by_id["sync-08"]["warnings"]
    assert by_id["sync-12"]["allowed_resolutions"] == ["ignore", "retry"]
    assert by_id["sync-13"]["allowed_resolutions"] == ["ignore", "revert"]
    assert by_id["sync-14"]["allowed_resolutions"] == ["ignore", "retry", "revert"]
    assert "IGNORED_CREATE_WILL_RESURRECT_ON_EDIT" in by_id["sync-15"]["warnings"]
    assert "DELETE_PROTECTION_FLUSH_BLAST_RADIUS" in by_id["sync-16"]["warnings"]


def test_immutable_approval_decision_persists_and_returns_409_on_second_decision(api_client) -> None:
    client, db_file = api_client
    approval_id = "appr-550e8400-e29b-41d4-a716-446655440000"

    # First decision succeeds (200) and persists in SQLite
    first = client.post(
        f"/api/genie/approvals/{approval_id}/decide",
        json={
            "decision": "approve_once",
            "decided_by": "ops-lead@acme.io",
            "genie_id": "genie-payout-1",
            "conversation_id": "conv-991",
            "skill_id": "stripe_create_transfer",
        },
    )
    assert first.status_code == 200
    first_data = first.json()["data"]
    assert first_data["approval_id"] == approval_id
    assert first_data["decision"] == "approve_once"
    assert first_data["status"] == "approved"
    assert first_data["decided_by"] == "ops-lead@acme.io"

    # Second decision attempting to flip to reject returns 409 Conflict
    second = client.post(
        f"/api/genie/approvals/{approval_id}/decide",
        json={
            "decision": "reject",
            "decided_by": "other-reviewer@acme.io",
        },
    )
    assert second.status_code == 409
    err = second.json()["error"]
    assert err["code"] == "APPROVAL_ALREADY_DECIDED"
    assert err["existing_decision"] == "approve_once"
    assert err["status"] == "approved"

    # SQLite DB trigger independently blocks direct UPDATE attempts
    conn = sqlite3.connect(str(db_file))
    try:
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            conn.execute(
                "UPDATE genie_approvals SET status = 'rejected' WHERE approval_id = ?",
                (approval_id,),
            )
    finally:
        conn.close()

    # Subsequent /api/genie/audit referencing this approval_id enforces prior_decision immutability
    audit_resp = client.post(
        "/api/genie/audit",
        json={
            "name": "payout-genie",
            "region": "usnv",
            "status": "active",
            "tools": {
                "api_call": False,
                "execute_browser": False,
                "code_execution": False,
                "stacksync_ocr": False,
                "modify_scheduled_task": False,
                "web_search": False,
            },
            "skills": [
                {
                    "id": "stripe_create_transfer",
                    "enabled": True,
                    "is_mutating": True,
                    "approval_policy": "approval_required",
                }
            ],
            "proposed_action": {
                "approval_id": approval_id,
                "skill_id": "stripe_create_transfer",
                "arguments": {"amount_cents": 125000},
                "approval_decision": "reject",
            },
        },
    )
    assert audit_resp.status_code == 200
    assert audit_resp.json()["data"]["action_verdict"]["outcome"] == "REJECTED_ALREADY_DECIDED"

    # Reject decision on a fresh approval_id also locks immutably
    reject_id = "appr-reject-001"
    r1 = client.post(
        f"/api/genie/approvals/{reject_id}/decide",
        json={"decision": "reject", "decided_by": "secops@acme.io"},
    )
    assert r1.status_code == 200
    assert r1.json()["data"]["status"] == "rejected"

    r2 = client.post(
        f"/api/genie/approvals/{reject_id}/decide",
        json={"decision": "approve_once", "decided_by": "secops@acme.io"},
    )
    assert r2.status_code == 409

    # Invalid decision string returns 422
    bad = client.post(
        "/api/genie/approvals/appr-bad/decide",
        json={"decision": "always_allow", "decided_by": "secops@acme.io"},
    )
    assert bad.status_code == 422


def test_mcp_evaluate_endpoint(api_client) -> None:
    client, _ = api_client
    sample = next(c for c in ALL_EVAL_CASES if c["id"] == "mcp-01")
    resp = client.post("/api/mcp/evaluate", json=sample["input"])
    assert resp.status_code == 200
    body = resp.json()
    assert body["sha256"] == sample["expected_sha256"]
    assert body["data"]["stacksync_verdict"] == "allowed"
    assert body["data"]["fail_closed_verdict"] == "blocked"
    assert "MOST_PERMISSIVE_OVERRIDE" in body["data"]["hazards"]


def test_sync_triage_endpoint_and_idempotency(api_client) -> None:
    client, _ = api_client
    sample = next(c for c in ALL_EVAL_CASES if c["id"] == "sync-08")
    headers = {"Idempotency-Key": "sync-triage-key-001"}

    r1 = client.post("/api/sync/triage", json=sample["input"], headers=headers)
    assert r1.status_code == 200
    b1 = r1.json()
    assert b1["sha256"] == sample["expected_sha256"]
    assert b1["data"]["duplicate_risk"] is True
    assert b1["idempotency"]["replayed"] is False

    r2 = client.post("/api/sync/triage", json=sample["input"], headers=headers)
    assert r2.status_code == 200
    b2 = r2.json()
    assert b2["idempotency"]["replayed"] is True
    assert b2["idempotency"]["response_hash"] == b1["sha256"]


def test_live_audit_endpoint(api_client) -> None:
    client, _ = api_client
    resp = client.get("/api/audit/live")
    assert resp.status_code == 200
    body = resp.json()
    expected = audit_openapi_and_registries(LIVE_SNAPSHOT)
    assert body["sha256"] == digest_result(expected)
    assert body["data"]["total_operations"] == 131
    assert body["data"]["total_post_operations"] == 45
    assert body["data"]["region_optional_but_404_count"] == 7
    assert body["data"]["post_missing_idempotency_count"] == 29
    assert body["data"]["slug_conflict_count"] == 6
    assert body["data"]["ask_api_contract_violation"] is True


def test_evals_run_endpoint_passes_all_60(api_client) -> None:
    client, _ = api_client
    resp = client.get("/api/evals/run")
    assert resp.status_code == 200
    data = resp.json()["data"]
    assert data["total"] == 60
    assert data["passed"] == 60
    assert data["failed"] == 0
    assert len(data["results"]) == 60
    assert all(r["passed"] and r["sha256_match"] and r["assertions_passed"] for r in data["results"])


# ---------------------------------------------------------------------------
# 3. Stdio MCP Server Subprocess Handshake & Tool Execution
# ---------------------------------------------------------------------------


def test_mcp_stdio_server_handshake_and_all_5_tools() -> None:
    proc = subprocess.Popen(
        [sys.executable, str(MCP_SERVER_PATH)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        cwd=str(REPO_ROOT),
    )
    assert proc.stdin is not None and proc.stdout is not None

    def send_and_recv(payload: dict[str, Any]) -> dict[str, Any]:
        proc.stdin.write(json.dumps(payload) + "\n")
        proc.stdin.flush()
        line = proc.stdout.readline()
        assert line, f"MCP server closed stdout unexpectedly; stderr={proc.stderr.read() if proc.stderr else ''}"
        return json.loads(line)

    try:
        # 1. initialize
        init_resp = send_and_recv(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest-client", "version": "1.0.0"},
                },
            }
        )
        assert init_resp["jsonrpc"] == "2.0"
        assert init_resp["id"] == 1
        assert init_resp["result"]["serverInfo"]["name"] == "genie-rail-mcp"
        assert "tools" in init_resp["result"]["capabilities"]

        # 2. notifications/initialized (must NOT produce a response)
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
        proc.stdin.flush()

        # 3. tools/list (its response must come back directly with id=2, proving notification emitted nothing)
        list_resp = send_and_recv({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        assert list_resp["id"] == 2
        tools = list_resp["result"]["tools"]
        tool_names = [t["name"] for t in tools]
        assert tool_names == [
            "audit_genie_config",
            "evaluate_mcp_policies",
            "triage_sync_issue",
            "audit_live_openapi",
            "sanitize_sentry_url",
        ]
        for tool in tools:
            assert tool["annotations"]["readOnlyHint"] is True
            assert tool["annotations"]["destructiveHint"] is False

        # 4. tools/call on ALL 5 tools with exact SHA-256 verification against genie_rail_engine
        genie_case = next(c for c in ALL_EVAL_CASES if c["id"] == "genie-18")
        mcp_case = next(c for c in ALL_EVAL_CASES if c["id"] == "mcp-07")
        sync_case = next(c for c in ALL_EVAL_CASES if c["id"] == "sync-16")
        sentry_case = next(c for c in ALL_EVAL_CASES if c["id"] == "sentry-01")
        live_case = next(c for c in ALL_EVAL_CASES if c["id"] == "audit-01")

        tool_invocations = [
            (3, "audit_genie_config", genie_case["input"], genie_case["expected_sha256"]),
            (4, "evaluate_mcp_policies", mcp_case["input"], mcp_case["expected_sha256"]),
            (5, "triage_sync_issue", sync_case["input"], sync_case["expected_sha256"]),
            (6, "audit_live_openapi", {"use_live_snapshot": True}, live_case["expected_sha256"]),
            (7, "audit_live_openapi", {}, live_case["expected_sha256"]),
            (8, "sanitize_sentry_url", sentry_case["input"], sentry_case["expected_sha256"]),
        ]

        for req_id, tool_name, arguments, expected_sha in tool_invocations:
            resp = send_and_recv(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "tools/call",
                    "params": {"name": tool_name, "arguments": arguments},
                }
            )
            assert resp["id"] == req_id
            assert resp["result"]["isError"] is False
            text_payload = json.loads(resp["result"]["content"][0]["text"])
            assert text_payload["sha256"] == expected_sha
            assert resp["result"]["structuredContent"]["sha256"] == expected_sha

        # 5. Unknown tool returns JSON-RPC -32602 error
        err_resp = send_and_recv(
            {
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {"name": "nonexistent_tool", "arguments": {}},
            }
        )
        assert err_resp["id"] == 9
        assert err_resp["error"]["code"] == -32602

        # 6. Malformed JSON line returns JSON-RPC -32700 Parse error
        proc.stdin.write("{broken-json\n")
        proc.stdin.flush()
        parse_err = json.loads(proc.stdout.readline())
        assert parse_err["error"]["code"] == -32700

        proc.stdin.close()
        exit_code = proc.wait(timeout=5)
        stderr_out = proc.stderr.read() if proc.stderr else ""
        assert exit_code == 0, f"MCP server exited with {exit_code}: {stderr_out}"
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


# ---------------------------------------------------------------------------
# 4. Upstream Patches & PostgreSQL 16 Schema Validation
# ---------------------------------------------------------------------------


EXPECTED_PATCHES = [
    "01-stacksync-workflows-cdk-privacy-health-isolation.patch",
    "02-workflows-cdk-sentry-url-scrub-py312.patch",
    "03-skills-windows-posix-path-validator.patch",
]

HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


@pytest.mark.parametrize("patch_name", EXPECTED_PATCHES)
def test_patch_valid_unified_diff(patch_name: str) -> None:
    patch_path = PATCHES_DIR / patch_name
    assert patch_path.is_file(), f"Missing patch file: {patch_path}"
    lines = patch_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) > 0

    diff_headers = [l for l in lines if l.startswith("diff --git ")]
    minus_headers = [l for l in lines if l.startswith("--- a/")]
    plus_headers = [l for l in lines if l.startswith("+++ b/")]
    hunks = [i for i, l in enumerate(lines) if l.startswith("@@ ")]

    assert len(diff_headers) >= 1
    assert len(minus_headers) == len(diff_headers)
    assert len(plus_headers) == len(diff_headers)
    assert len(hunks) >= 1

    # Verify every hunk's line counts match its @@ -old_start,old_len +new_start,new_len @@ header
    for idx, hunk_line_idx in enumerate(hunks):
        m = HUNK_RE.match(lines[hunk_line_idx])
        assert m is not None, f"Invalid hunk header in {patch_name}: {lines[hunk_line_idx]}"
        expected_old = int(m.group(2)) if m.group(2) is not None else 1
        expected_new = int(m.group(4)) if m.group(4) is not None else 1

        end_idx = hunks[idx + 1] if idx + 1 < len(hunks) else len(lines)
        actual_old = 0
        actual_new = 0
        for body_line in lines[hunk_line_idx + 1 : end_idx]:
            if body_line.startswith(("diff --git ", "index ", "--- ", "+++ ")):
                break
            if body_line.startswith("\\ No newline"):
                continue
            if body_line.startswith("-"):
                actual_old += 1
            elif body_line.startswith("+"):
                actual_new += 1
            elif body_line.startswith(" ") or body_line == "":
                actual_old += 1
                actual_new += 1
            else:
                pytest.fail(f"Unexpected diff line prefix in {patch_name}: {body_line!r}")

        assert actual_old == expected_old, f"{patch_name} hunk {idx}: old lines {actual_old} != {expected_old}"
        assert actual_new == expected_new, f"{patch_name} hunk {idx}: new lines {actual_new} != {expected_new}"


def test_postgres_schema_ddl_tables_constraints_and_indexes() -> None:
    sql = SCHEMA_PATH.read_text(encoding="utf-8")
    sql_lower = sql.lower()

    # Balanced parentheses across entire DDL
    assert sql.count("(") == sql.count(")"), "Unbalanced parentheses in schema.sql"
    assert "begin;" in sql_lower and "commit;" in sql_lower

    required_tables = [
        "genie_configs",
        "genie_approvals",
        "mcp_policy_verdicts",
        "sync_records",
        "sync_issues",
        "sync_idempotency_keys",
    ]
    for tbl in required_tables:
        assert re.search(rf"create\s+table\s+if\s+not\s+exists\s+{tbl}\s*\(", sql_lower), (
            f"Missing CREATE TABLE for {tbl}"
        )

    # Key domain constraints & columns
    assert "'usnv'" in sql_lower and "'besg'" in sql_lower
    assert "'active'" in sql_lower and "'inactive'" in sql_lower
    assert "'awaiting_approval'" in sql_lower and "'approved'" in sql_lower and "'rejected'" in sql_lower
    assert "enforce_genie_approval_immutability" in sql_lower
    assert "before update on genie_approvals" in sql_lower
    assert "references sync_records(stacksync_record_id) on delete cascade" in sql_lower
    assert "primary key (workspace_id, idempotency_key)" in sql_lower
    assert "on sync_issues (updated_at, issue_id)" in sql_lower
    assert "hazards" in sql_lower and "text[]" in sql_lower
    assert "ignore_tombstone" in sql_lower and "next_retry_at" in sql_lower

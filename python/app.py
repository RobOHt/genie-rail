"""GenieRail Python REST API backend.

Uses Pydantic v2 for strict request validation, SQLite3 for persistent immutable
approval decisions and idempotency key tracking, and Flask 3.1 (runtime-available
WSGI fallback matching Stacksync's own stacksync-workflows-cdk Flask server when
FastAPI is not installed in the environment).

Endpoints:
  GET  /health
  POST /api/genie/audit
  POST /api/genie/approvals/<approval_id>/decide
  POST /api/mcp/evaluate
  POST /api/sync/triage
  GET  /api/audit/live
  GET  /api/evals/run
"""

from __future__ import annotations

import json
import os
import sqlite3
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from flask import Flask, Response, jsonify, request
from pydantic import BaseModel, ConfigDict, Field, ValidationError

_THIS_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _THIS_DIR.parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from genie_rail_engine import (  # noqa: E402
    audit_genie_config,
    audit_openapi_and_registries,
    canonical_json,
    digest_result,
    dispatch_eval_case,
    evaluate_mcp_policies,
    triage_sync_issue,
)

LIVE_AUDIT_PATH = _REPO_ROOT / "src" / "data" / "liveAuditData.json"
EVAL_CASES_PATH = _REPO_ROOT / "evals" / "cases.json"
DEFAULT_DB_PATH = Path(
    os.environ.get("GENIE_RAIL_DB_PATH") or (Path(tempfile.gettempdir()) / "genie_rail_state.db")
)


# ---------------------------------------------------------------------------
# Pydantic v2 Request Schemas
# ---------------------------------------------------------------------------


class ProposedActionModel(BaseModel):
    model_config = ConfigDict(extra="allow")

    skill_id: str = ""
    arguments: dict[str, Any] = Field(default_factory=dict)
    approval_id: str | None = None
    approval_decision: str = "none"
    prior_decision: str = "none"
    idempotency_key: str = ""
    seen_idempotency_keys: list[str] = Field(default_factory=list)


class GenieAuditRequest(BaseModel):
    model_config = ConfigDict(extra="allow")

    workspace_id: str = "default-workspace"
    name: str = "unnamed-genie"
    region: str = "usnv"
    status: str = "active"
    master_prompt: str = ""
    tools: dict[str, bool] | None = None
    skills: list[dict[str, Any]] = Field(default_factory=list)
    interfaces: list[dict[str, Any]] = Field(default_factory=list)
    resources: list[dict[str, Any]] = Field(default_factory=list)
    knowledge_bases: list[dict[str, Any]] = Field(default_factory=list)
    previous_skills: list[dict[str, Any]] = Field(default_factory=list)
    previous_interfaces: list[dict[str, Any]] = Field(default_factory=list)
    proposed_action: ProposedActionModel | None = None


class ApprovalDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: Literal["approve_once", "reject"]
    decided_by: str = Field(min_length=1, max_length=256)
    genie_id: str = Field(default="default-genie", min_length=1, max_length=128)
    conversation_id: str = Field(default="default-conversation", min_length=1, max_length=128)
    skill_id: str = Field(default="unspecified-skill", min_length=1, max_length=128)
    payload_hash: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")


class McpEvaluateRequest(BaseModel):
    model_config = ConfigDict(extra="allow")

    user_id: str = ""
    user_groups: list[str] = Field(default_factory=list)
    app_slug: str = Field(min_length=1)
    action_id: str = Field(min_length=1)
    action_type: Literal["read", "write", "delete"] = "read"
    payload: dict[str, Any] = Field(default_factory=dict)
    record_fields: dict[str, Any] = Field(default_factory=dict)
    is_new_connector_action: bool = False
    default_policy: dict[str, Any] | None = None
    custom_policies: list[dict[str, Any]] = Field(default_factory=list)


class SyncTriageRequest(BaseModel):
    model_config = ConfigDict(extra="allow")

    workspace_id: str = "default-workspace"
    status_code: int = 0
    error_code: str = ""
    message: str = ""
    action: Literal["create", "update", "delete"] = "update"
    direction: Literal["two_way", "one_way_to_dest", "one_way_to_source"] = "two_way"
    sync_status: Literal["running", "paused_temporarily", "stopped"] = "running"
    already_ignored: bool = False
    subsequent_source_edit: bool = False
    failed_payload: dict[str, Any] = Field(default_factory=dict)
    latest_source_record: dict[str, Any] = Field(default_factory=dict)
    dest_existing_records: list[dict[str, Any]] = Field(default_factory=list)
    match_keys: list[str] = Field(default_factory=list)
    delete_protection_held_count: int = Field(default=0, ge=0)
    cascade_children_count: int = Field(default=0, ge=0)
    rate_limiter: dict[str, Any] = Field(default_factory=dict)
    attempt: int = Field(default=1, ge=1)


# ---------------------------------------------------------------------------
# SQLite State Store (Approvals + Idempotency Keys)
# ---------------------------------------------------------------------------


class StateStore:
    """Thread-safe per-call SQLite store enforcing immutable approvals and idempotency keys."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS genie_approvals (
                    approval_id     TEXT PRIMARY KEY,
                    genie_id        TEXT NOT NULL,
                    conversation_id TEXT NOT NULL,
                    skill_id        TEXT NOT NULL,
                    payload_hash    TEXT NOT NULL,
                    decision        TEXT NOT NULL CHECK (decision IN ('approve_once', 'reject')),
                    status          TEXT NOT NULL CHECK (status IN ('approved', 'rejected')),
                    decided_by      TEXT NOT NULL,
                    decided_at      TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TRIGGER IF NOT EXISTS trg_genie_approvals_no_update
                BEFORE UPDATE ON genie_approvals
                BEGIN
                    SELECT RAISE(ABORT, 'Approval decision is immutable once finalized');
                END;
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS sync_idempotency_keys (
                    workspace_id    TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    operation_id    TEXT NOT NULL,
                    response_hash   TEXT NOT NULL,
                    created_at      TEXT NOT NULL,
                    PRIMARY KEY (workspace_id, idempotency_key)
                )
                """
            )
            conn.commit()

    def ping(self) -> bool:
        with self._connect() as conn:
            row = conn.execute("SELECT 1 AS ok").fetchone()
            return bool(row and row["ok"] == 1)

    def get_approval(self, approval_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM genie_approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
            return dict(row) if row is not None else None

    def record_approval_decision(
        self,
        *,
        approval_id: str,
        genie_id: str,
        conversation_id: str,
        skill_id: str,
        payload_hash: str,
        decision: Literal["approve_once", "reject"],
        decided_by: str,
    ) -> tuple[bool, dict[str, Any]]:
        """Atomically persist an immutable approval decision.

        Returns (created: True, row) on first decision, or (created: False, existing_row)
        if approval_id has already been finalized.
        """
        status = "approved" if decision == "approve_once" else "rejected"
        decided_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        with self._connect() as conn:
            try:
                conn.execute(
                    """
                    INSERT INTO genie_approvals (
                        approval_id, genie_id, conversation_id, skill_id,
                        payload_hash, decision, status, decided_by, decided_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        approval_id,
                        genie_id,
                        conversation_id,
                        skill_id,
                        payload_hash,
                        decision,
                        status,
                        decided_by,
                        decided_at,
                    ),
                )
                conn.commit()
                return True, {
                    "approval_id": approval_id,
                    "genie_id": genie_id,
                    "conversation_id": conversation_id,
                    "skill_id": skill_id,
                    "payload_hash": payload_hash,
                    "decision": decision,
                    "status": status,
                    "decided_by": decided_by,
                    "decided_at": decided_at,
                }
            except sqlite3.IntegrityError:
                row = conn.execute(
                    "SELECT * FROM genie_approvals WHERE approval_id = ?",
                    (approval_id,),
                ).fetchone()
                return False, dict(row) if row is not None else {}

    def get_idempotency_key(self, workspace_id: str, idempotency_key: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT workspace_id, idempotency_key, operation_id, response_hash, created_at
                FROM sync_idempotency_keys
                WHERE workspace_id = ? AND idempotency_key = ?
                """,
                (workspace_id, idempotency_key),
            ).fetchone()
            return dict(row) if row is not None else None

    def record_idempotency_key(
        self,
        *,
        workspace_id: str,
        idempotency_key: str,
        operation_id: str,
        response_hash: str,
    ) -> tuple[bool, dict[str, Any]]:
        created_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        with self._connect() as conn:
            try:
                conn.execute(
                    """
                    INSERT INTO sync_idempotency_keys (
                        workspace_id, idempotency_key, operation_id, response_hash, created_at
                    )
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (workspace_id, idempotency_key, operation_id, response_hash, created_at),
                )
                conn.commit()
                return True, {
                    "workspace_id": workspace_id,
                    "idempotency_key": idempotency_key,
                    "operation_id": operation_id,
                    "response_hash": response_hash,
                    "created_at": created_at,
                }
            except sqlite3.IntegrityError:
                row = conn.execute(
                    """
                    SELECT workspace_id, idempotency_key, operation_id, response_hash, created_at
                    FROM sync_idempotency_keys
                    WHERE workspace_id = ? AND idempotency_key = ?
                    """,
                    (workspace_id, idempotency_key),
                ).fetchone()
                return False, dict(row) if row is not None else {}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def _resolve_field(obj: Any, dotted_path: str) -> Any:
    cur = obj
    for part in dotted_path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            raise KeyError(dotted_path)
    return cur


def _parse_json_body() -> dict[str, Any]:
    raw = request.get_json(silent=True)
    if not isinstance(raw, dict):
        raise ValueError("Request body must be a JSON object")
    return raw


# ---------------------------------------------------------------------------
# Application Factory
# ---------------------------------------------------------------------------


def create_app(
    db_path: str | Path | None = None,
    *,
    live_audit_path: Path = LIVE_AUDIT_PATH,
    eval_cases_path: Path = EVAL_CASES_PATH,
) -> Flask:
    """Create and configure the GenieRail WSGI/Flask application."""
    flask_app = Flask("genie_rail")
    store = StateStore(db_path if db_path is not None else DEFAULT_DB_PATH)
    flask_app.config["STATE_STORE"] = store

    @flask_app.after_request
    def _add_cors_headers(resp: Response) -> Response:
        resp.headers["Access-Control-Allow-Origin"] = "*"
        resp.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
        resp.headers["Access-Control-Allow-Headers"] = "Content-Type, Idempotency-Key"
        return resp

    @flask_app.errorhandler(ValidationError)
    def _handle_validation_error(err: ValidationError) -> tuple[Response, int]:
        return jsonify({"error": {"code": "VALIDATION_ERROR", "details": err.errors()}}), 422

    @flask_app.errorhandler(ValueError)
    def _handle_value_error(err: ValueError) -> tuple[Response, int]:
        return jsonify({"error": {"code": "BAD_REQUEST", "message": str(err)}}), 400

    @flask_app.errorhandler(Exception)
    def _handle_unexpected_error(err: Exception) -> tuple[Response, int]:
        # Zero-secret error envelope: never leak raw exception message or stack traces.
        return (
            jsonify(
                {
                    "error": {
                        "code": "INTERNAL_ERROR",
                        "message": f"Internal server error ({type(err).__name__})",
                    }
                }
            ),
            500,
        )

    @flask_app.get("/health")
    def health() -> tuple[Response, int]:
        db_ok = store.ping()
        eval_cases = _load_json(eval_cases_path) if eval_cases_path.is_file() else []
        if not db_ok:
            return jsonify({"data": {"status": "unhealthy", "engine": "genie-rail", "eval_cases": len(eval_cases)}}), 503
        return (
            jsonify(
                {
                    "data": {
                        "status": "healthy",
                        "engine": "genie-rail",
                        "eval_cases": len(eval_cases),
                    }
                }
            ),
            200,
        )

    @flask_app.post("/api/genie/audit")
    def api_genie_audit() -> tuple[Response, int]:
        raw = _parse_json_body()
        req = GenieAuditRequest.model_validate(raw)
        payload = req.model_dump(exclude_none=True)
        workspace_id = str(payload.get("workspace_id") or "default-workspace")

        # Hydrate persisted approval immutability and idempotency keys when supplied.
        header_idem = (request.headers.get("Idempotency-Key") or "").strip()
        proposed = payload.get("proposed_action")
        if isinstance(proposed, dict):
            approval_id = proposed.get("approval_id")
            if isinstance(approval_id, str) and approval_id.strip():
                existing = store.get_approval(approval_id.strip())
                if existing and proposed.get("prior_decision") in (None, "", "none"):
                    proposed["prior_decision"] = existing["decision"]

            idem_key = str(proposed.get("idempotency_key") or header_idem).strip()
            if idem_key:
                proposed["idempotency_key"] = idem_key
                seen = list(proposed.get("seen_idempotency_keys") or [])
                if store.get_idempotency_key(workspace_id, idem_key) is not None and idem_key not in seen:
                    seen.append(idem_key)
                proposed["seen_idempotency_keys"] = seen

        result = audit_genie_config(payload)
        sha256 = digest_result(result)

        # Persist newly executed idempotency key for mutating/direct execution outcomes.
        if isinstance(proposed, dict):
            idem_key = str(proposed.get("idempotency_key") or "").strip()
            verdict = result.get("action_verdict")
            if (
                idem_key
                and isinstance(verdict, dict)
                and verdict.get("outcome") in ("EXECUTED_DIRECTLY", "EXECUTED_AFTER_APPROVAL")
            ):
                store.record_idempotency_key(
                    workspace_id=workspace_id,
                    idempotency_key=idem_key,
                    operation_id="api_genie_audit",
                    response_hash=sha256,
                )

        return jsonify({"data": result, "sha256": sha256}), 200

    @flask_app.post("/api/genie/approvals/<approval_id>/decide")
    def api_genie_approval_decide(approval_id: str) -> tuple[Response, int]:
        clean_id = approval_id.strip()
        if not clean_id or len(clean_id) > 128:
            raise ValueError("Invalid approval_id")
        raw = _parse_json_body()
        req = ApprovalDecisionRequest.model_validate(raw)
        payload_hash = req.payload_hash or digest_result(
            {
                "approval_id": clean_id,
                "genie_id": req.genie_id,
                "conversation_id": req.conversation_id,
                "skill_id": req.skill_id,
            }
        )

        created, row = store.record_approval_decision(
            approval_id=clean_id,
            genie_id=req.genie_id,
            conversation_id=req.conversation_id,
            skill_id=req.skill_id,
            payload_hash=payload_hash,
            decision=req.decision,
            decided_by=req.decided_by,
        )
        if not created:
            return (
                jsonify(
                    {
                        "error": {
                            "code": "APPROVAL_ALREADY_DECIDED",
                            "message": (
                                f"Approval decision is immutable; already finalized as {row.get('decision')}."
                            ),
                            "approval_id": clean_id,
                            "existing_decision": row.get("decision"),
                            "status": row.get("status"),
                            "decided_by": row.get("decided_by"),
                            "decided_at": row.get("decided_at"),
                        }
                    }
                ),
                409,
            )
        return jsonify({"data": row, "sha256": digest_result(row)}), 200

    @flask_app.post("/api/mcp/evaluate")
    def api_mcp_evaluate() -> tuple[Response, int]:
        raw = _parse_json_body()
        req = McpEvaluateRequest.model_validate(raw)
        payload = req.model_dump(exclude_none=True)
        result = evaluate_mcp_policies(payload)
        return jsonify({"data": result, "sha256": digest_result(result)}), 200

    @flask_app.post("/api/sync/triage")
    def api_sync_triage() -> tuple[Response, int]:
        raw = _parse_json_body()
        req = SyncTriageRequest.model_validate(raw)
        payload = req.model_dump(exclude_none=True)
        result = triage_sync_issue(payload)
        sha256 = digest_result(result)

        response_body: dict[str, Any] = {"data": result, "sha256": sha256}
        idem_key = (request.headers.get("Idempotency-Key") or "").strip()
        if idem_key:
            workspace_id = str(payload.get("workspace_id") or "default-workspace")
            created, rec = store.record_idempotency_key(
                workspace_id=workspace_id,
                idempotency_key=idem_key,
                operation_id="api_sync_triage",
                response_hash=sha256,
            )
            response_body["idempotency"] = {
                "key": idem_key,
                "replayed": not created,
                "response_hash": rec["response_hash"],
            }
        return jsonify(response_body), 200

    @flask_app.get("/api/audit/live")
    def api_audit_live() -> tuple[Response, int]:
        snapshot = _load_json(live_audit_path)
        result = audit_openapi_and_registries(snapshot)
        return (
            jsonify(
                {
                    "data": result,
                    "sha256": digest_result(result),
                    "audited_at": snapshot.get("audited_at"),
                    "upstream_commits": snapshot.get("upstream_commits"),
                }
            ),
            200,
        )

    @flask_app.get("/api/evals/run")
    def api_evals_run() -> tuple[Response, int]:
        cases: list[dict[str, Any]] = _load_json(eval_cases_path)
        live_snapshot = _load_json(live_audit_path)

        results: list[dict[str, Any]] = []
        passed_count = 0

        for case in cases:
            dispatched = dispatch_eval_case(case, live_snapshot=live_snapshot)
            output = dispatched["output"]
            actual_sha = dispatched["sha256"]
            expected_sha = str(case["expected_sha256"])
            sha_ok = actual_sha == expected_sha

            assertions_ok = True
            failed_assertions: list[str] = []
            for field_path, expected_val in (case.get("assertions") or {}).items():
                try:
                    actual_val = _resolve_field(output, field_path)
                except KeyError:
                    assertions_ok = False
                    failed_assertions.append(f"{field_path}:missing")
                    continue
                if actual_val != expected_val:
                    assertions_ok = False
                    failed_assertions.append(f"{field_path}:{actual_val!r}!={expected_val!r}")

            case_passed = sha_ok and assertions_ok
            if case_passed:
                passed_count += 1

            results.append(
                {
                    "id": case["id"],
                    "engine": case["engine"],
                    "title": case["title"],
                    "passed": case_passed,
                    "sha256": actual_sha,
                    "expected_sha256": expected_sha,
                    "sha256_match": sha_ok,
                    "assertions_passed": assertions_ok,
                    "failed_assertions": failed_assertions,
                }
            )

        suite_digest = digest_result([{"id": r["id"], "sha256": r["sha256"]} for r in results])
        return (
            jsonify(
                {
                    "data": {
                        "total": len(cases),
                        "passed": passed_count,
                        "failed": len(cases) - passed_count,
                        "suite_sha256": suite_digest,
                        "results": results,
                    }
                }
            ),
            200,
        )

    return flask_app


app = create_app()


if __name__ == "__main__":
    host = os.environ.get("GENIE_RAIL_HOST", "127.0.0.1")
    port = int(os.environ.get("GENIE_RAIL_PORT", "8000"))
    app.run(host=host, port=port, debug=False)

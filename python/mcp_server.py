"""GenieRail JSON-RPC 2.0 stdio MCP server.

Exposes 5 read-only deterministic audit and verification tools backed directly by
genie_rail_engine.py:
  - audit_genie_config
  - evaluate_mcp_policies
  - triage_sync_issue
  - audit_live_openapi
  - sanitize_sentry_url

Protocol: line-delimited JSON-RPC 2.0 over stdin/stdout (never writes logs to stdout).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

# Ensure sibling import works regardless of working directory or PYTHONPATH.
_THIS_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _THIS_DIR.parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from genie_rail_engine import (  # noqa: E402
    audit_genie_config,
    audit_openapi_and_registries,
    canonical_json,
    digest_result,
    evaluate_mcp_policies,
    sanitize_sentry_url,
    triage_sync_issue,
)

LIVE_AUDIT_PATH = _REPO_ROOT / "src" / "data" / "liveAuditData.json"
DEFAULT_PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {
    "name": "genie-rail-mcp",
    "version": "1.0.0",
}

READ_ONLY_ANNOTATIONS = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}

TOOLS: list[dict[str, Any]] = [
    {
        "name": "audit_genie_config",
        "description": (
            "Audit a Stacksync Genie configuration for side-door bypasses (api_call, code_execution, "
            "execute_browser, modify_scheduled_task), web_search exfiltration, raw secrets, genies_save "
            "list overwrites, region validity, and runtime approval/idempotency gating."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "region": {"type": "string", "enum": ["usnv", "besg"]},
                "status": {"type": "string", "enum": ["active", "inactive"]},
                "master_prompt": {"type": "string"},
                "tools": {"type": "object"},
                "skills": {"type": "array", "items": {"type": "object"}},
                "interfaces": {"type": "array", "items": {"type": "object"}},
                "resources": {"type": "array", "items": {"type": "object"}},
                "knowledge_bases": {"type": "array", "items": {"type": "object"}},
                "previous_skills": {"type": "array", "items": {"type": "object"}},
                "previous_interfaces": {"type": "array", "items": {"type": "object"}},
                "proposed_action": {"type": "object"},
            },
            "additionalProperties": True,
        },
        "annotations": READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "evaluate_mcp_policies",
        "description": (
            "Compare Stacksync MCP Gateway live Most-Permissive-Wins policy composition against "
            "Fail-Closed (Deny-Overrides) semantics, detecting privilege escalations, paused policy "
            "fallbacks, future connector action expansion, nullified read scrubs, and free-text value leaks."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "user_id": {"type": "string"},
                "user_groups": {"type": "array", "items": {"type": "string"}},
                "app_slug": {"type": "string"},
                "action_id": {"type": "string"},
                "action_type": {"type": "string", "enum": ["read", "write", "delete"]},
                "payload": {"type": "object"},
                "record_fields": {"type": "object"},
                "is_new_connector_action": {"type": "boolean"},
                "default_policy": {"type": "object"},
                "custom_policies": {"type": "array", "items": {"type": "object"}},
            },
            "required": ["app_slug", "action_id"],
            "additionalProperties": True,
        },
        "annotations": READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "triage_sync_issue",
        "description": (
            "Deterministically triage a Stacksync Two-Way Sync issue before retry/revert/ignore: "
            "classifies transient vs structural errors, computes Retry-After / capped exponential backoff, "
            "checks destination duplicate match keys, diffs latest vs failed snapshots, and calculates "
            "delete-protection cascade blast radius."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "status_code": {"type": "integer"},
                "error_code": {"type": "string"},
                "message": {"type": "string"},
                "action": {"type": "string", "enum": ["create", "update", "delete"]},
                "direction": {
                    "type": "string",
                    "enum": ["two_way", "one_way_to_dest", "one_way_to_source"],
                },
                "sync_status": {
                    "type": "string",
                    "enum": ["running", "paused_temporarily", "stopped"],
                },
                "already_ignored": {"type": "boolean"},
                "subsequent_source_edit": {"type": "boolean"},
                "failed_payload": {"type": "object"},
                "latest_source_record": {"type": "object"},
                "dest_existing_records": {"type": "array", "items": {"type": "object"}},
                "match_keys": {"type": "array", "items": {"type": "string"}},
                "delete_protection_held_count": {"type": "integer"},
                "cascade_children_count": {"type": "integer"},
                "rate_limiter": {"type": "object"},
                "attempt": {"type": "integer"},
            },
            "additionalProperties": True,
        },
        "annotations": READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "audit_live_openapi",
        "description": (
            "Lint Stacksync's live 131-operation OpenAPI 3.1 specs, connectors.json vs skills apps.json "
            "slug drift, and Ask API health contract. Pass {} or {\"use_live_snapshot\": true} to audit "
            "src/data/liveAuditData.json, or supply a custom snapshot object."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "use_live_snapshot": {"type": "boolean"},
                "operations": {"type": "array", "items": {"type": "object"}},
                "connectors_json": {"type": "array", "items": {"type": "object"}},
                "skills_apps_json": {"type": "array", "items": {"type": "object"}},
                "slug_conflicts": {"type": "array", "items": {"type": "object"}},
                "live_ask_api_probe": {"type": "object"},
            },
            "additionalProperties": True,
        },
        "annotations": READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "sanitize_sentry_url",
        "description": (
            "Sanitize a URL using the workflows-cdk sentry.py scrubber fix: retains scheme, host "
            "(including bracketed IPv6), port, and path while stripping userinfo credentials, query "
            "strings, and URL fragments."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
            },
            "required": ["url"],
            "additionalProperties": False,
        },
        "annotations": READ_ONLY_ANNOTATIONS,
    },
]


def _load_live_snapshot() -> dict[str, Any]:
    with LIVE_AUDIT_PATH.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def _execute_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if name == "audit_genie_config":
        result = audit_genie_config(arguments)
    elif name == "evaluate_mcp_policies":
        result = evaluate_mcp_policies(arguments)
    elif name == "triage_sync_issue":
        result = triage_sync_issue(arguments)
    elif name == "audit_live_openapi":
        use_live = bool(arguments.get("use_live_snapshot", False)) or (
            "operations" not in arguments
            and "connectors_json" not in arguments
            and "skills_apps_json" not in arguments
            and "live_ask_api_probe" not in arguments
        )
        snapshot = _load_live_snapshot() if use_live else arguments
        result = audit_openapi_and_registries(snapshot)
    elif name == "sanitize_sentry_url":
        if "url" not in arguments:
            raise ValueError("Missing required argument: url")
        result = {"sanitized_url": sanitize_sentry_url(str(arguments["url"]))}
    else:
        raise KeyError(f"Unknown tool: {name}")

    envelope = {
        "result": result,
        "sha256": digest_result(result),
    }
    return {
        "content": [
            {
                "type": "text",
                "text": canonical_json(envelope),
            }
        ],
        "structuredContent": envelope,
        "isError": False,
    }


def _jsonrpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def handle_message(msg: dict[str, Any]) -> dict[str, Any] | None:
    """Process one decoded JSON-RPC 2.0 request/notification. Returns None for notifications."""
    if not isinstance(msg, dict):
        return _jsonrpc_error(None, -32600, "Invalid Request: expected JSON object")

    method = msg.get("method")
    req_id = msg.get("id")
    is_notification = "id" not in msg
    params = msg.get("params") or {}

    if not isinstance(method, str) or not method:
        if is_notification:
            return None
        return _jsonrpc_error(req_id, -32600, "Invalid Request: missing method")

    # Notifications receive no response per JSON-RPC 2.0 specification.
    if method == "notifications/initialized" or method.startswith("notifications/"):
        return None

    if method == "initialize":
        client_version = params.get("protocolVersion") if isinstance(params, dict) else None
        protocol_version = str(client_version) if client_version else DEFAULT_PROTOCOL_VERSION
        return _jsonrpc_result(
            req_id,
            {
                "protocolVersion": protocol_version,
                "capabilities": {
                    "tools": {"listChanged": False},
                },
                "serverInfo": SERVER_INFO,
            },
        )

    if method == "ping":
        return _jsonrpc_result(req_id, {})

    if method == "tools/list":
        return _jsonrpc_result(req_id, {"tools": TOOLS})

    if method == "tools/call":
        if not isinstance(params, dict):
            return _jsonrpc_error(req_id, -32602, "Invalid params: expected object")
        tool_name = params.get("name")
        arguments = params.get("arguments")
        if not isinstance(tool_name, str) or not tool_name:
            return _jsonrpc_error(req_id, -32602, "Invalid params: missing tool name")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            return _jsonrpc_error(req_id, -32602, "Invalid params: arguments must be an object")
        try:
            tool_result = _execute_tool(tool_name, arguments)
            return _jsonrpc_result(req_id, tool_result)
        except KeyError as exc:
            return _jsonrpc_error(req_id, -32602, str(exc.args[0]))
        except ValueError as exc:
            return _jsonrpc_error(req_id, -32602, str(exc))
        except Exception as exc:  # noqa: BLE001
            return _jsonrpc_error(req_id, -32603, f"Internal error ({type(exc).__name__})")

    if is_notification:
        return None
    return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")


def serve_stdio() -> None:
    """Read line-delimited JSON-RPC 2.0 messages from stdin and write responses to stdout."""
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            response: dict[str, Any] | None = _jsonrpc_error(None, -32700, "Parse error: invalid JSON")
        else:
            response = handle_message(msg)

        if response is not None:
            sys.stdout.write(json.dumps(response, separators=(",", ":"), ensure_ascii=False) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    serve_stdio()

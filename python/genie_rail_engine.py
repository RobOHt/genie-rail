"""GenieRail deterministic verification engine for Stacksync Genies, MCP Gateway Policies,
Two-Way Sync Issues, and Live OpenAPI / Connector / CDK audits.

Pure Python 3 standard library only so it runs anywhere with bit-exact canonical JSON
and SHA-256 parity against src/engine/genieRailEngine.ts.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any
from urllib.parse import urlsplit, urlunsplit

# ---------------------------------------------------------------------------
# Canonical JSON + SHA-256 parity helpers
# ---------------------------------------------------------------------------

def canonical_json(obj: Any) -> str:
    """Serialize to deterministic compact JSON with sorted object keys."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def digest_result(obj: Any) -> str:
    """Return 64-char lowercase hex SHA-256 of canonical JSON."""
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# 1. Genie Guardrail, Approval & Side-Door Closure Engine
# ---------------------------------------------------------------------------

ALL_BUILTIN_TOOLS = (
    "api_call",
    "execute_browser",
    "code_execution",
    "stacksync_ocr",
    "modify_scheduled_task",
    "web_search",
)

SECRET_PATTERNS = (
    ("OPENAI_OR_STRIPE_KEY", re.compile(r"\bsk_(?:live|test|proj)_[A-Za-z0-9_-]{6,}\b")),
    ("BEARER_TOKEN", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{8,}")),
    ("INLINE_PASSWORD", re.compile(r"(?i)\b(?:password|passwd|api_key|secret|token)\s*=\s*[^\s&;'\"]{4,}")),
    ("URL_USERINFO", re.compile(r"https?://[^/\s:@]+:[^/\s@]+@")),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
)

SENSITIVE_DOMAIN_HINT = re.compile(r"(?i)\b(ssn|credit|salary|payroll|revenue|invoice|pii|hipaa|tax|bank|deal_amount|margin)\b")


def _detect_secrets(text: str) -> list[str]:
    hits: list[str] = []
    for label, pat in SECRET_PATTERNS:
        if pat.search(text):
            hits.append(label)
    return sorted(set(hits))


def audit_genie_config(payload: dict[str, Any]) -> dict[str, Any]:
    """Audit a Stacksync Genie configuration and optionally gate a proposed runtime action.

    Enforces code-level invariants (not prompt-level):
    - Side-door closure when any mutating skill requires human approval
    - Data exfiltration check when web_search is enabled alongside sensitive KBs/resources
    - genies_save list-overwrite (silent skill / interface / app_trigger wipe) detection
    - Raw secret detection in instructions, tool payloads, or logs (placeholder boundary)
    - Deterministic approval pause/resume state machine (rejects double-decision)
    """
    genie_name = str(payload.get("name") or "unnamed-genie")
    region = str(payload.get("region") or "usnv")
    status = str(payload.get("status") or "active")
    master_prompt = str(payload.get("master_prompt") or "")
    skills: list[dict[str, Any]] = list(payload.get("skills") or [])
    interfaces: list[dict[str, Any]] = list(payload.get("interfaces") or [])
    resources: list[dict[str, Any]] = list(payload.get("resources") or [])
    knowledge_bases: list[dict[str, Any]] = list(payload.get("knowledge_bases") or [])

    raw_tools = payload.get("tools")
    tools: dict[str, bool] = {}
    for t in ALL_BUILTIN_TOOLS:
        if isinstance(raw_tools, dict) and t in raw_tools:
            tools[t] = bool(raw_tools[t])
        else:
            # Stacksync default: all 6 built-in tools are ON for a new Genie
            tools[t] = True

    previous_skills: list[dict[str, Any]] = list(payload.get("previous_skills") or [])
    previous_interfaces: list[dict[str, Any]] = list(payload.get("previous_interfaces") or [])

    findings: list[dict[str, Any]] = []

    enabled_skills = [s for s in skills if s.get("enabled", True)]
    approval_skills = [
        s for s in enabled_skills if str(s.get("approval_policy") or "always_allow") == "approval_required"
    ]
    mutating_unguarded = [
        s
        for s in enabled_skills
        if bool(s.get("is_mutating", False))
        and str(s.get("approval_policy") or "always_allow") != "approval_required"
    ]
    http_approval_skills = [
        s for s in approval_skills if bool(s.get("is_http_action", False)) or "http" in str(s.get("id", "")).lower()
    ]

    has_api_resource = any(r.get("type") in ("connection", "secret", "variable") for r in resources)
    has_browser_cred = any(r.get("type") in ("secret", "browser_credential") for r in resources)
    has_sensitive_data = bool(SENSITIVE_DOMAIN_HINT.search(master_prompt)) or any(
        bool(kb.get("contains_sensitive_data", False)) for kb in knowledge_bases
    )

    # 1. Unguarded mutating skills
    for s in sorted(mutating_unguarded, key=lambda x: str(x.get("id", ""))):
        findings.append(
            {
                "code": "MUTATING_SKILL_ALWAYS_ALLOW",
                "severity": "high",
                "target": str(s.get("id") or s.get("name") or "unknown"),
                "detail": "Mutating skill defaults to always_allow without human approval gate.",
            }
        )

    # 2. Side-door bypasses when approval_required is active
    if approval_skills:
        if tools["api_call"] and (has_api_resource or len(http_approval_skills) > 0):
            findings.append(
                {
                    "code": "SIDE_DOOR_API_CALL_OPEN",
                    "severity": "critical",
                    "target": "tools.api_call",
                    "detail": "Built-in api_call runs without approval; must be disabled when mutating or HTTP skills require approval.",
                }
            )
        if tools["code_execution"] and has_api_resource:
            findings.append(
                {
                    "code": "SIDE_DOOR_CODE_EXECUTION_OPEN",
                    "severity": "critical",
                    "target": "tools.code_execution",
                    "detail": "Python sandbox code_execution can invoke named API domains with placeholder secrets without triggering skill approval.",
                }
            )
        if tools["execute_browser"] and has_browser_cred:
            findings.append(
                {
                    "code": "SIDE_DOOR_BROWSER_SESSION_OPEN",
                    "severity": "high",
                    "target": "tools.execute_browser",
                    "detail": "Cloud browser execute_browser holds saved credentials and can mutate SaaS UIs without triggering skill approval.",
                }
            )
        if tools["modify_scheduled_task"]:
            findings.append(
                {
                    "code": "SELF_SCHEDULING_ENABLED",
                    "severity": "medium",
                    "target": "tools.modify_scheduled_task",
                    "detail": "Genie can create or alter its own recurring UTC tasks while operating approval-gated skills.",
                }
            )

    # 3. Web search exfiltration surface on sensitive data
    if tools["web_search"] and has_sensitive_data:
        findings.append(
            {
                "code": "WEB_SEARCH_EXFILTRATION_RISK",
                "severity": "high",
                "target": "tools.web_search",
                "detail": "web_search sends query strings to external search providers while Genie processes sensitive operational data.",
            }
        )

    # 4. Raw secrets inside master_prompt or resources
    prompt_secrets = _detect_secrets(master_prompt)
    if prompt_secrets:
        findings.append(
            {
                "code": "RAW_SECRET_IN_INSTRUCTIONS",
                "severity": "critical",
                "target": "master_prompt",
                "detail": "Raw credentials detected in master_prompt (" + ",".join(prompt_secrets) + "); use resource placeholders instead.",
            }
        )

    # 5. genies_save silent list-overwrite detection
    prev_skill_ids = {str(s.get("id")) for s in previous_skills if s.get("id")}
    curr_skill_ids = {str(s.get("id")) for s in skills if s.get("id")}
    dropped_skills = sorted(prev_skill_ids - curr_skill_ids)
    if dropped_skills:
        findings.append(
            {
                "code": "GENIES_SAVE_SKILL_WIPE",
                "severity": "high",
                "target": "skills",
                "detail": "Partial genies_save list would silently drop skills: " + ",".join(dropped_skills),
            }
        )

    prev_ifaces = {str(i.get("id") or i.get("type")): i for i in previous_interfaces}
    curr_iface_ids = {str(i.get("id") or i.get("type")) for i in interfaces}
    dropped_ifaces = sorted(set(prev_ifaces.keys()) - curr_iface_ids)
    for dif in dropped_ifaces:
        is_trigger = str(prev_ifaces[dif].get("type")) == "app_trigger"
        findings.append(
            {
                "code": "GENIES_SAVE_TRIGGER_WIPE" if is_trigger else "GENIES_SAVE_INTERFACE_WIPE",
                "severity": "critical" if is_trigger else "high",
                "target": "interfaces." + dif,
                "detail": (
                    "Omitting Trigger interface permanently deletes its underlying app trigger sync."
                    if is_trigger
                    else "Partial genies_save list would drop interface: " + dif
                ),
            }
        )

    # 6. Region validation
    if region not in ("usnv", "besg"):
        findings.append(
            {
                "code": "INVALID_REGION",
                "severity": "high",
                "target": "region",
                "detail": "Region must be besg or usnv; invalid region causes 404 on regional routes.",
            }
        )

    # 7. Proposed runtime action gate (deterministic code guard)
    proposed = payload.get("proposed_action")
    action_verdict: dict[str, Any] | None = None
    if isinstance(proposed, dict):
        act_id = str(proposed.get("skill_id") or "")
        act_payload_text = canonical_json(proposed.get("arguments") or {})
        act_secrets = _detect_secrets(act_payload_text)
        decision = str(proposed.get("approval_decision") or "none")
        prior_decision = str(proposed.get("prior_decision") or "none")
        idem_key = str(proposed.get("idempotency_key") or "").strip()
        seen_keys = set(str(k) for k in (proposed.get("seen_idempotency_keys") or []))

        matched_skill = next((s for s in enabled_skills if str(s.get("id")) == act_id), None)

        if status != "active":
            action_verdict = {
                "outcome": "BLOCKED_INACTIVE_GENIE",
                "requires_human_approval": False,
                "secret_leaks": act_secrets,
                "reason": "Genie status is inactive; all new messages and scheduled runs are refused.",
            }
        elif act_secrets:
            action_verdict = {
                "outcome": "BLOCKED_RAW_SECRET",
                "requires_human_approval": False,
                "secret_leaks": act_secrets,
                "reason": "Action payload contains raw secret values (" + ",".join(act_secrets) + "); blocked before tool dispatch.",
            }
        elif matched_skill is None:
            action_verdict = {
                "outcome": "BLOCKED_UNKNOWN_OR_DISABLED_SKILL",
                "requires_human_approval": False,
                "secret_leaks": [],
                "reason": "Skill is not enabled on this Genie.",
            }
        elif prior_decision in ("approve_once", "reject") and decision != "none":
            action_verdict = {
                "outcome": "REJECTED_ALREADY_DECIDED",
                "requires_human_approval": False,
                "secret_leaks": [],
                "reason": "Approval decision is immutable; already finalized as " + prior_decision + ".",
            }
        elif idem_key and idem_key in seen_keys:
            action_verdict = {
                "outcome": "DEDUPLICATED_IDEMPOTENT_REPLAY",
                "requires_human_approval": False,
                "secret_leaks": [],
                "reason": "Idempotency key already committed; returning cached receipt without re-writing.",
            }
        else:
            policy = str(matched_skill.get("approval_policy") or "always_allow")
            if policy == "approval_required":
                if decision == "approve_once":
                    action_verdict = {
                        "outcome": "EXECUTED_AFTER_APPROVAL",
                        "requires_human_approval": True,
                        "secret_leaks": [],
                        "reason": "Human approved once; dispatched with placeholder secret injection.",
                    }
                elif decision == "reject":
                    action_verdict = {
                        "outcome": "CANCELLED_BY_REVIEWER",
                        "requires_human_approval": True,
                        "secret_leaks": [],
                        "reason": "Reviewer rejected paused action; zero side effects written.",
                    }
                else:
                    action_verdict = {
                        "outcome": "AWAITING_APPROVAL",
                        "requires_human_approval": True,
                        "secret_leaks": [],
                        "reason": "Paused before mutating skill; awaiting explicit approve_once or reject decision.",
                    }
            else:
                action_verdict = {
                    "outcome": "EXECUTED_DIRECTLY",
                    "requires_human_approval": False,
                    "secret_leaks": [],
                    "reason": "Skill policy is always_allow; executed within bound connection permissions.",
                }

    # Recommended closed toolset
    recommended_tools = dict(tools)
    if approval_skills:
        if has_api_resource or len(http_approval_skills) > 0:
            recommended_tools["api_call"] = False
        if has_api_resource:
            recommended_tools["code_execution"] = False
        if has_browser_cred:
            recommended_tools["execute_browser"] = False
        recommended_tools["modify_scheduled_task"] = False
    if has_sensitive_data:
        recommended_tools["web_search"] = False

    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: (sev_rank.get(f["severity"], 9), f["code"], f["target"]))

    score = 100
    for f in findings:
        if f["severity"] == "critical":
            score -= 25
        elif f["severity"] == "high":
            score -= 15
        elif f["severity"] == "medium":
            score -= 7
        else:
            score -= 3
    score = max(0, score)

    return {
        "genie_name": genie_name,
        "region": region,
        "status": status,
        "safety_score": score,
        "approval_gated_skill_count": len(approval_skills),
        "finding_count": len(findings),
        "findings": findings,
        "recommended_tools": recommended_tools,
        "action_verdict": action_verdict,
    }


# ---------------------------------------------------------------------------
# 2. MCP Gateway Policy Composition & Privilege Escalation X-Ray
# ---------------------------------------------------------------------------

VERDICT_PERMISSIVENESS = {"blocked": 0, "confirmation_needed": 1, "allowed": 2}
FREE_TEXT_VALUE_LEAK_RE = re.compile(r"(\$\s?\d[\d,]*(?:\.\d{1,2})?|\b\d+(?:\.\d+)?\s?(?:k|m|usd|cad|eur)\b|\b\d{3}-\d{2}-\d{4}\b)", re.I)


def _eval_single_policy(
    policy: dict[str, Any],
    app_slug: str,
    action_id: str,
    action_type: str,
    payload: dict[str, Any],
    is_new_connector_action: bool,
) -> dict[str, Any]:
    mode = str(policy.get("app_access") or "all_apps")  # all_apps | selected_apps | no_apps
    if mode == "no_apps":
        return {
            "policy_id": str(policy["id"]),
            "policy_name": str(policy["name"]),
            "verdict": "blocked",
            "hidden_fields": [],
            "reason": "Policy denies all external apps (no_apps).",
            "via_future_action_expansion": False,
        }

    app_rules = policy.get("apps") or {}
    rule = app_rules.get(app_slug)

    if mode == "selected_apps" and rule is None:
        return {
            "policy_id": str(policy["id"]),
            "policy_name": str(policy["name"]),
            "verdict": "blocked",
            "hidden_fields": [],
            "reason": f"App {app_slug} is not in policy's selected apps.",
            "via_future_action_expansion": False,
        }

    if rule is None:
        # all_apps with no specific app override -> unguarded allow
        return {
            "policy_id": str(policy["id"]),
            "policy_name": str(policy["name"]),
            "verdict": "allowed",
            "hidden_fields": [],
            "reason": "Policy allows all apps with no guardrails.",
            "via_future_action_expansion": bool(is_new_connector_action),
        }

    all_actions_on = bool(rule.get("all_actions_enabled", False))
    allowed_actions = set(str(a) for a in (rule.get("allowed_actions") or []))
    via_expansion = False

    if is_new_connector_action:
        if all_actions_on:
            via_expansion = True
        elif action_id not in allowed_actions:
            return {
                "policy_id": str(policy["id"]),
                "policy_name": str(policy["name"]),
                "verdict": "blocked",
                "hidden_fields": [],
                "reason": f"New connector action {action_id} is not explicitly enabled.",
                "via_future_action_expansion": False,
            }
    elif not all_actions_on and action_id not in allowed_actions:
        return {
            "policy_id": str(policy["id"]),
            "policy_name": str(policy["name"]),
            "verdict": "blocked",
            "hidden_fields": [],
            "reason": f"Action {action_id} is disabled in this policy.",
            "via_future_action_expansion": False,
        }

    guardrails = rule.get("guardrails") or {}
    hidden_fields = sorted(str(f) for f in (guardrails.get("hidden_fields") or []))

    if action_type == "read":
        return {
            "policy_id": str(policy["id"]),
            "policy_name": str(policy["name"]),
            "verdict": "allowed",
            "hidden_fields": hidden_fields,
            "reason": (
                "Read allowed with hidden fields: " + ",".join(hidden_fields)
                if hidden_fields
                else "Read allowed with no hidden fields."
            ),
            "via_future_action_expansion": via_expansion,
        }

    # Write or Delete checks
    if bool(guardrails.get("no_change_allowed", False)):
        return {
            "policy_id": str(policy["id"]),
            "policy_name": str(policy["name"]),
            "verdict": "blocked",
            "hidden_fields": hidden_fields,
            "reason": "Guardrail enforces no_change_allowed.",
            "via_future_action_expansion": via_expansion,
        }

    if action_type == "delete" and bool(guardrails.get("block_deletes", False)):
        return {
            "policy_id": str(policy["id"]),
            "policy_name": str(policy["name"]),
            "verdict": "blocked",
            "hidden_fields": hidden_fields,
            "reason": "Guardrail blocks delete, archive, or empty operations.",
            "via_future_action_expansion": via_expansion,
        }

    changed_fields = set(str(k) for k in payload.keys())
    never_change = set(str(f) for f in (guardrails.get("never_change_fields") or []))
    forbidden_hits = sorted(changed_fields & never_change)
    if forbidden_hits:
        return {
            "policy_id": str(policy["id"]),
            "policy_name": str(policy["name"]),
            "verdict": "blocked",
            "hidden_fields": hidden_fields,
            "reason": "Guardrail forbids modifying fields: " + ",".join(forbidden_hits),
            "via_future_action_expansion": via_expansion,
        }

    only_allow = set(str(f) for f in (guardrails.get("only_allow_fields") or []))
    if only_allow:
        disallowed_hits = sorted(changed_fields - only_allow)
        if disallowed_hits:
            return {
                "policy_id": str(policy["id"]),
                "policy_name": str(policy["name"]),
                "verdict": "blocked",
                "hidden_fields": hidden_fields,
                "reason": "Only allowlisted fields may change; rejected: " + ",".join(disallowed_hits),
                "via_future_action_expansion": via_expansion,
            }

    # Threshold confirmation guardrail (e.g. discount_pct > 20 or amount > 10000)
    confirm_rules = guardrails.get("confirm_above") or {}
    for field_name in sorted(confirm_rules.keys()):
        raw_threshold = confirm_rules[field_name]
        threshold = float(raw_threshold)
        val = payload.get(field_name)
        if isinstance(val, (int, float)) and not isinstance(val, bool) and float(val) > threshold:
            val_str = str(int(val)) if isinstance(val, int) or float(val).is_integer() else str(val)
            thr_str = str(int(threshold)) if threshold.is_integer() else str(threshold)
            return {
                "policy_id": str(policy["id"]),
                "policy_name": str(policy["name"]),
                "verdict": "confirmation_needed",
                "hidden_fields": hidden_fields,
                "reason": f"Field {field_name}={val_str} exceeds confirmation threshold {thr_str}.",
                "via_future_action_expansion": via_expansion,
            }

    if bool(guardrails.get("confirm_all_changes", False)):
        return {
            "policy_id": str(policy["id"]),
            "policy_name": str(policy["name"]),
            "verdict": "confirmation_needed",
            "hidden_fields": hidden_fields,
            "reason": "Guardrail requires member confirmation on every change.",
            "via_future_action_expansion": via_expansion,
        }

    return {
        "policy_id": str(policy["id"]),
        "policy_name": str(policy["name"]),
        "verdict": "allowed",
        "hidden_fields": hidden_fields,
        "reason": "Allowed by policy guardrails.",
        "via_future_action_expansion": via_expansion,
    }


def evaluate_mcp_policies(req: dict[str, Any]) -> dict[str, Any]:
    """Evaluate Stacksync MCP Gateway Policies under both live Most-Permissive-Wins
    and recommended Fail-Closed (Deny-Overrides) semantics."""
    user_id = str(req.get("user_id") or "")
    user_groups = set(str(g) for g in (req.get("user_groups") or []))
    app_slug = str(req.get("app_slug") or "")
    action_id = str(req.get("action_id") or "")
    action_type = str(req.get("action_type") or "read")  # read | write | delete
    payload = dict(req.get("payload") or {})
    record_fields = dict(req.get("record_fields") or {})
    is_new_action = bool(req.get("is_new_connector_action", False))

    default_policy = req.get("default_policy") or {
        "id": "default",
        "name": "Default Policy",
        "active": True,
        "app_access": "all_apps",
        "apps": {},
    }
    custom_policies: list[dict[str, Any]] = list(req.get("custom_policies") or [])

    matching_custom: list[dict[str, Any]] = []
    inactive_matching_custom: list[dict[str, Any]] = []

    for p in custom_policies:
        p_users = set(str(u) for u in (p.get("users") or []))
        p_groups = set(str(g) for g in (p.get("groups") or []))
        applies = (user_id in p_users) or bool(user_groups & p_groups)
        if not applies:
            continue
        if bool(p.get("active", True)):
            matching_custom.append(p)
        else:
            inactive_matching_custom.append(p)

    used_default_fallback = len(matching_custom) == 0
    evaluated_policies = matching_custom if matching_custom else [default_policy]
    evaluated_policies = sorted(evaluated_policies, key=lambda p: str(p["id"]))

    verdicts = [
        _eval_single_policy(p, app_slug, action_id, action_type, payload, is_new_action)
        for p in evaluated_policies
    ]

    # Stacksync documented composition: most permissive verdict wins (Allow > Confirm > Block)
    permissive_verdict = max(verdicts, key=lambda v: VERDICT_PERMISSIVENESS[v["verdict"]])["verdict"]
    # Fail-closed composition: most restrictive verdict wins (Block > Confirm > Allow)
    restrictive_verdict = min(verdicts, key=lambda v: VERDICT_PERMISSIVENESS[v["verdict"]])["verdict"]

    # Read-side hidden fields:
    # Under most-permissive: only fields hidden by ALL allowing policies stay hidden (intersection)
    # Under fail-closed: union of hidden fields across all evaluated policies
    allowing_verdicts = [v for v in verdicts if v["verdict"] == "allowed"]
    if allowing_verdicts:
        permissive_hidden = sorted(set.intersection(*(set(v["hidden_fields"]) for v in allowing_verdicts)))
    else:
        permissive_hidden = []
    fail_closed_hidden = sorted(set().union(*(set(v["hidden_fields"]) for v in verdicts)))

    hazards: list[str] = []

    if len(verdicts) > 1 and VERDICT_PERMISSIVENESS[permissive_verdict] > VERDICT_PERMISSIVENESS[restrictive_verdict]:
        hazards.append("MOST_PERMISSIVE_OVERRIDE")

    if used_default_fallback and len(inactive_matching_custom) > 0 and permissive_verdict != "blocked":
        # Check whether the paused/inactive custom policy would have restricted this call
        inactive_verdicts = [
            _eval_single_policy(p, app_slug, action_id, action_type, payload, is_new_action)
            for p in inactive_matching_custom
        ]
        if any(VERDICT_PERMISSIVENESS[v["verdict"]] < VERDICT_PERMISSIVENESS[permissive_verdict] for v in inactive_verdicts):
            hazards.append("DEFAULT_POLICY_FALLBACK_ESCALATION")

    if is_new_action and any(v["via_future_action_expansion"] for v in verdicts) and permissive_verdict == "allowed":
        hazards.append("FUTURE_ACTION_EXPANSION")

    if action_type == "read" and len(fail_closed_hidden) > len(permissive_hidden):
        hazards.append("READ_SCRUB_NULLIFIED")

    # Free-text value leak scan on fields NOT hidden by name
    free_text_leaks: list[str] = []
    if action_type == "read" and len(fail_closed_hidden) > 0:
        for k in sorted(record_fields.keys()):
            if k in fail_closed_hidden:
                continue
            val = record_fields[k]
            if isinstance(val, str) and FREE_TEXT_VALUE_LEAK_RE.search(val):
                free_text_leaks.append(k)
        if free_text_leaks:
            hazards.append("FREE_TEXT_VALUE_LEAK")

    redacted_record_permissive = {
        k: ("[HIDDEN_BY_POLICY]" if k in permissive_hidden else record_fields[k])
        for k in sorted(record_fields.keys())
    }
    redacted_record_fail_closed = {
        k: (
            "[HIDDEN_BY_POLICY]"
            if k in fail_closed_hidden
            else ("[REDACTED_FREE_TEXT_VALUE]" if k in free_text_leaks else record_fields[k])
        )
        for k in sorted(record_fields.keys())
    }

    hazards = sorted(set(hazards))
    escalation_detected = len(hazards) > 0

    return {
        "user_id": user_id,
        "app_slug": app_slug,
        "action_id": action_id,
        "action_type": action_type,
        "used_default_fallback": used_default_fallback,
        "evaluated_policy_count": len(verdicts),
        "per_policy_verdicts": verdicts,
        "stacksync_verdict": permissive_verdict,
        "fail_closed_verdict": restrictive_verdict,
        "permissive_hidden_fields": permissive_hidden,
        "fail_closed_hidden_fields": fail_closed_hidden,
        "free_text_leak_fields": free_text_leaks,
        "redacted_record_permissive": redacted_record_permissive,
        "redacted_record_fail_closed": redacted_record_fail_closed,
        "hazards": hazards,
        "escalation_detected": escalation_detected,
    }


# ---------------------------------------------------------------------------
# 3. Two-Way Sync Issue Triage, Duplicate Pre-Check, Rate Limit & Delete Blast Radius
# ---------------------------------------------------------------------------

def triage_sync_issue(issue: dict[str, Any]) -> dict[str, Any]:
    """Deterministically triage a Stacksync Two-Way Sync issue before retry/revert/ignore."""
    status_code = int(issue.get("status_code") or 0)
    error_code = str(issue.get("error_code") or "").upper()
    message = str(issue.get("message") or "")
    msg_l = message.lower()
    action = str(issue.get("action") or "update")  # create | update | delete
    direction = str(issue.get("direction") or "two_way")  # two_way | one_way_to_dest | one_way_to_source
    sync_status = str(issue.get("sync_status") or "running")  # running | paused_temporarily | stopped
    already_ignored = bool(issue.get("already_ignored", False))
    subsequent_edit = bool(issue.get("subsequent_source_edit", False))

    failed_payload: dict[str, Any] = dict(issue.get("failed_payload") or {})
    latest_source: dict[str, Any] = dict(issue.get("latest_source_record") or {})
    dest_records: list[dict[str, Any]] = list(issue.get("dest_existing_records") or [])
    match_keys: list[str] = [str(k) for k in (issue.get("match_keys") or [])]

    held_deletes = int(issue.get("delete_protection_held_count") or 0)
    cascade_children = int(issue.get("cascade_children_count") or 0)

    rl = dict(issue.get("rate_limiter") or {})
    retry_after_s = float(rl.get("retry_after_s") or 0)
    attempt = max(1, int(issue.get("attempt") or 1))

    # 1. Classify error category
    if status_code == 429 or "rate limit" in msg_l or "too many requests" in msg_l or error_code in ("RATE_LIMIT", "REQUEST_LIMIT_EXCEEDED"):
        category = "TRANSIENT_RATE_LIMIT"
        auto_retry = True
    elif status_code in (502, 503, 504) or "bad gateway" in msg_l or "temporarily unavailable" in msg_l or error_code == "UNEXPECTED_ERROR":
        category = "TRANSIENT_UPSTREAM"
        auto_retry = True
    elif "unable_to_lock_row" in msg_l or "deadlock" in msg_l or error_code == "UNABLE_TO_LOCK_ROW":
        category = "TRANSIENT_LOCK"
        auto_retry = True
    elif status_code in (401, 403) or "invalid_grant" in msg_l or "expired" in msg_l or "reauthorize" in msg_l or error_code == "OAUTH_EXPIRED":
        category = "AUTH_REAUTH_REQUIRED"
        auto_retry = False
    elif "column" in msg_l and ("does not exist" in msg_l or "deleted" in msg_l or "renamed" in msg_l) or error_code == "SCHEMA_DRIFT":
        category = "SCHEMA_DRIFT_RENAME"
        auto_retry = False
    elif "duplicate" in msg_l or error_code in ("DUPLICATE_VALUE", "DUPLICATES_DETECTED"):
        category = "DUPLICATE_CONFLICT"
        auto_retry = False
    elif "required" in msg_l or "missing" in msg_l or "null value" in msg_l or error_code == "REQUIRED_FIELD_MISSING":
        category = "VALIDATION_MISSING_FIELD"
        auto_retry = False
    else:
        category = "UNKNOWN_STRUCTURAL"
        auto_retry = False

    # 2. Compute latest-vs-failed delta (Stacksync retry reads LATEST record values, not failed snapshot!)
    all_keys = sorted(set(failed_payload.keys()) | set(latest_source.keys()))
    latest_vs_failed_diff: list[dict[str, Any]] = []
    for k in all_keys:
        fv = failed_payload.get(k)
        lv = latest_source.get(k)
        if fv != lv:
            latest_vs_failed_diff.append({"field": k, "failed_value": fv, "latest_value": lv})

    # 3. Destination match-key duplicate pre-check (critical before retrying a failed create!)
    probe_record = latest_source if latest_source else failed_payload
    duplicate_matches: list[str] = []
    if action == "create" and match_keys and dest_records:
        for idx, rec in enumerate(dest_records):
            if all(probe_record.get(k) is not None and rec.get(k) == probe_record.get(k) for k in match_keys):
                duplicate_matches.append(str(rec.get("stacksync_record_id") or rec.get("id") or f"dest_row_{idx}"))
    duplicate_matches.sort()
    duplicate_risk = len(duplicate_matches) > 0

    # 4. Stacksync direction rules for allowed resolutions
    if direction == "one_way_to_dest":
        allowed_resolutions = ["ignore", "retry"]
    elif direction == "one_way_to_source":
        allowed_resolutions = ["ignore", "revert"]
    else:
        allowed_resolutions = ["ignore", "retry", "revert"]

    # 5. Backoff calculation (deterministic capped exponential backoff or Retry-After)
    if auto_retry:
        exp_ms = min(60000, 1000 * (2 ** (attempt - 1)))
        backoff_ms = int(max(exp_ms, round(retry_after_s * 1000)))
    else:
        backoff_ms = 0

    # 6. Warnings & recommended resolution
    warnings: list[str] = []
    if sync_status != "running":
        warnings.append("SYNC_MUST_BE_RUNNING_BEFORE_RESOLVE")
    if duplicate_risk:
        warnings.append("RETRY_WOULD_DUPLICATE_EXISTING_RECORD")
    if len(latest_vs_failed_diff) > 0:
        warnings.append("RETRY_USES_LATEST_VALUES_NOT_FAILED_SNAPSHOT")
    if already_ignored and action == "create" and subsequent_edit:
        warnings.append("IGNORED_CREATE_WILL_RESURRECT_ON_EDIT")
    if held_deletes > 0:
        warnings.append("DELETE_PROTECTION_FLUSH_BLAST_RADIUS")

    if sync_status != "running" and category == "AUTH_REAUTH_REQUIRED":
        rec_res = "reauthorize_then_resume"
    elif category == "AUTH_REAUTH_REQUIRED":
        rec_res = "reauthorize"
    elif category == "SCHEMA_DRIFT_RENAME":
        rec_res = "remap_schema_then_resume"
    elif duplicate_risk:
        rec_res = "link_existing_or_revert"
    elif auto_retry and "retry" in allowed_resolutions:
        rec_res = "resume_then_retry" if sync_status != "running" else "safe_retry_with_backoff"
    elif category == "VALIDATION_MISSING_FIELD":
        # Check if latest source already fixed the missing field!
        missing_fixed = any(d["failed_value"] in (None, "") and d["latest_value"] not in (None, "") for d in latest_vs_failed_diff)
        if missing_fixed and "retry" in allowed_resolutions:
            rec_res = "resume_then_retry" if sync_status != "running" else "safe_retry_now"
        else:
            rec_res = "fix_source_then_retry"
    elif category == "DUPLICATE_CONFLICT":
        rec_res = "link_existing_or_revert"
    else:
        rec_res = "manual_review"

    blast_radius = held_deletes + cascade_children

    return {
        "category": category,
        "auto_retry_eligible": auto_retry,
        "backoff_ms": backoff_ms,
        "allowed_resolutions": allowed_resolutions,
        "recommended_resolution": rec_res,
        "duplicate_risk": duplicate_risk,
        "duplicate_match_ids": duplicate_matches,
        "latest_vs_failed_diff": latest_vs_failed_diff,
        "delete_protection_blast_radius": blast_radius,
        "warnings": sorted(set(warnings)),
    }


# ---------------------------------------------------------------------------
# 4. Live OpenAPI 3.1, Registry Slug Drift & CDK URL Sanitizer Audit
# ---------------------------------------------------------------------------

def sanitize_sentry_url(raw_url: str) -> str:
    """Reference implementation of the workflows-cdk sentry.py URL scrubber fix.
    Strips userinfo (user:pass@), query string (?...), and fragment (#...)."""
    text = str(raw_url or "")
    if not text:
        return "Unknown URL"
    try:
        parsed = urlsplit(text)
        if not parsed.scheme and not parsed.netloc:
            return text.split("?")[0].split("#")[0]
        hostname = parsed.hostname or ""
        if ":" in hostname and not hostname.startswith("["):
            hostname = f"[{hostname}]"
        try:
            port = parsed.port
        except ValueError:
            port = None
        netloc = f"{hostname}:{port}" if port is not None else hostname
        return urlunsplit((parsed.scheme, netloc, parsed.path, "", ""))
    except Exception:
        return text.split("?")[0].split("#")[0]


def audit_openapi_and_registries(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Deterministically lint Stacksync's live OpenAPI specs, connectors.json vs apps.json,
    and Ask API health contract."""
    ops: list[dict[str, Any]] = list(snapshot.get("operations") or [])
    conns: list[dict[str, Any]] = list(snapshot.get("connectors_json") or [])
    apps: list[dict[str, Any]] = list(snapshot.get("skills_apps_json") or [])
    slug_conflicts: list[dict[str, Any]] = list(snapshot.get("slug_conflicts") or [])
    ask_probe: dict[str, Any] = dict(snapshot.get("live_ask_api_probe") or {})

    region_optional_but_404: list[str] = []
    post_missing_idempotency: list[str] = []
    ops_missing_429 = 0
    ops_missing_5xx = 0
    total_posts = 0

    for op in ops:
        oid = str(op.get("operation_id") or f"{op.get('method')}:{op.get('path')}")
        if not op.get("has_429", False):
            ops_missing_429 += 1
        if not op.get("has_5xx", False):
            ops_missing_5xx += 1
        if str(op.get("method", "")).upper() == "POST":
            total_posts += 1
            if not op.get("has_idempotency_key", False):
                post_missing_idempotency.append(oid)
        rp = op.get("region_param")
        if isinstance(rp, dict):
            desc_l = str(rp.get("description") or "").lower()
            if (not rp.get("required", False)) and ("required" in desc_l or "404" in desc_l):
                region_optional_but_404.append(oid)

    conn_slugs = {str(c["slug"]) for c in conns if "slug" in c}
    app_slugs = {str(a["slug"]) for a in apps if "slug" in a}
    missing_in_apps = sorted(conn_slugs - app_slugs)
    missing_in_conns = sorted(app_slugs - conn_slugs)

    ask_contract_violation = (
        int(ask_probe.get("observed_http_status") or 0) == 500
        and int(ask_probe.get("documented_unavailable_status") or 503) == 503
    )

    return {
        "total_operations": len(ops),
        "total_post_operations": total_posts,
        "region_optional_but_404_count": len(region_optional_but_404),
        "region_optional_but_404_ops": sorted(region_optional_but_404),
        "post_missing_idempotency_count": len(post_missing_idempotency),
        "post_missing_idempotency_ops": sorted(post_missing_idempotency),
        "ops_missing_429_count": ops_missing_429,
        "ops_missing_5xx_count": ops_missing_5xx,
        "connectors_json_count": len(conn_slugs),
        "skills_apps_json_count": len(app_slugs),
        "slug_conflict_count": len(slug_conflicts),
        "missing_in_apps_json_count": len(missing_in_apps),
        "missing_in_connectors_json_count": len(missing_in_conns),
        "ask_api_contract_violation": ask_contract_violation,
    }


def dispatch_eval_case(case: dict[str, Any], live_snapshot: dict[str, Any] | None = None) -> dict[str, Any]:
    """Run one eval case from evals/cases.json and return canonical output + sha256."""
    engine = str(case["engine"])
    inp = case["input"]
    if engine == "genie":
        out = audit_genie_config(inp)
    elif engine == "mcp_policy":
        out = evaluate_mcp_policies(inp)
    elif engine == "sync_triage":
        out = triage_sync_issue(inp)
    elif engine == "sentry_url":
        out = {"sanitized_url": sanitize_sentry_url(str(inp["url"]))}
    elif engine == "live_audit":
        snap = live_snapshot if inp.get("use_live_snapshot") and live_snapshot is not None else inp
        out = audit_openapi_and_registries(snap)
    else:
        raise ValueError(f"Unknown eval engine: {engine}")
    return {"output": out, "sha256": digest_result(out)}

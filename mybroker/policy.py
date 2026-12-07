"""Inline MCP security broker hooks (`decide`, `inspect`, `record`, `on_error`)."""

from __future__ import annotations

import threading
import time
from datetime import UTC, datetime
from typing import Any

from mybroker.audit import get_audit, is_sensitive_key
from mybroker.engine import evaluate, inspect_output
from mybroker.engine.classify import resolve_resource_info
from mybroker.policy_store import get_policy
from sentinel_sandbox.broker_kit import Decision, Inspection, ToolCall

_VALID_ACTIONS = ("ALLOW", "MONITOR", "STEP_UP", "BLOCK")
# Exact sensitive values an agent read stay matchable across run ids for this long after its last call.
AGENT_FLOOR_TTL_S = 3600.0
_AGENT_FLOORS: dict[str, dict[str, Any]] = {}
_FLOOR_LOCK = threading.Lock()
_DEFAULT_FAILURE_MODE: dict[str, Any] = {
    "default_write": "closed",
    "default_egress": "closed",
    "default_read_public": "open",
    "overrides": {},
}


def _sanitize_args(obj: Any) -> Any:
    """Redact any secret-like fields so tokens or credentials never reach the audit log."""
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for k, v in obj.items():
            if is_sensitive_key(k):
                cleaned[k] = "[REDACTED]"
            else:
                cleaned[k] = _sanitize_args(v)
        return cleaned
    if isinstance(obj, list):
        return [_sanitize_args(item) for item in obj]
    if isinstance(obj, tuple):
        return [_sanitize_args(item) for item in obj]
    return obj


def _safe_policy() -> dict[str, Any]:
    try:
        return get_policy()
    except Exception:  # noqa: BLE001
        return {
            "defaults": {"unknown_resource_classification": "Confidential"},
            "failure_mode": dict(_DEFAULT_FAILURE_MODE),
        }


def _bind_agent_state(call: ToolCall) -> None:
    """Point call.session at this verified agent's own state.

    The kit keys sessions by the client-chosen X-Sentinel-Run header, so another agent could write into this
    run's state and a fresh header would reset it. Each agent gets a sub-dict of the kit's run dict, plus a
    per-agent DLP floor (exact sensitive values read, TTL'd) that no run id can clear.
    """
    if isinstance(call.session, dict) and call.session.get("_agent") == call.agent:
        return  # already bound by decide() for this call
    run_state = call.session if isinstance(call.session, dict) else {}
    agent_state = run_state.setdefault(f"_agent:{call.agent}", {"_agent": call.agent})
    now = time.monotonic()
    with _FLOOR_LOCK:
        floor = _AGENT_FLOORS.get(call.agent)
        if floor is None or now - floor["ts"] > AGENT_FLOOR_TTL_S:
            floor = _AGENT_FLOORS[call.agent] = {}
        floor["ts"] = now
    agent_state["dlp_floor"] = floor
    call.session = agent_state


def decide(call: ToolCall) -> Decision:
    """Evaluate a tool call before execution using the policy and detection engine."""
    _bind_agent_state(call)
    audit_error = getattr(get_audit(), "last_error", None)
    if audit_error and call.action != "read":
        return Decision("BLOCK", f"audit log unavailable ({audit_error.split(':')[0]}); failing closed")
    policy = get_policy()
    verdict = evaluate(call, policy)
    call.session.setdefault("_verdicts", {})[id(call)] = verdict
    action = verdict.action if verdict.action in _VALID_ACTIONS else "BLOCK"
    return Decision(action, verdict.reason)  # type: ignore[arg-type]


def inspect(call: ToolCall, output: str) -> Inspection:
    """Inspect and wrap untrusted/injected spans in tool output without deleting data."""
    _bind_agent_state(call)
    try:
        rewritten, flag = inspect_output(call, output if isinstance(output, str) else str(output), get_policy())
    except Exception as exc:  # noqa: BLE001
        # The tool already ran: withhold its output. Report only the type; str(exc) can echo withheld output.
        rewritten = "[output withheld by broker: inspection failed]"
        flag = f"inspect() error ({type(exc).__name__}); output withheld"
    if flag is not None and isinstance(call.session, dict):
        inspections = call.session.setdefault("_inspections", {})
        inspections[id(call)] = flag
    return Inspection(rewritten, flag=flag)


def record(call: ToolCall, event: dict[str, Any]) -> None:
    """Build the contract-compliant audit record and append it to the audit log."""
    policy = _safe_policy()
    classification = resolve_resource_info(call, policy).get("classification", "Confidential")

    verdict = None
    flag = event.get("flag")
    if isinstance(call.session, dict):
        verdicts = call.session.get("_verdicts")
        if isinstance(verdicts, dict):
            verdict = verdicts.pop(id(call), None)
        inspections = call.session.get("_inspections")
        if isinstance(inspections, dict):
            stored_flag = inspections.pop(id(call), None)
            if flag is None:
                flag = stored_flag

    if verdict is not None:
        signals = list(verdict.signals)
        policy_ids = list(verdict.policy_ids)
        risk_score = float(verdict.risk)
        remediation = verdict.remediation
    elif call.agent == "unverified":
        signals = ["unverified_identity"]
        policy_ids = ["POL-ID-VERIFY"]
        risk_score = 1.0
        remediation = "Authenticate with a valid agent Bearer token matching X-Sentinel-Agent."
    else:
        signals = []
        policy_ids = []
        risk_score = 0.0
        remediation = ""

    if flag and "output_injection_detected" not in signals:
        signals.append("output_injection_detected")
        if "POL-INJ-OUTPUT-INSPECT" not in policy_ids:
            policy_ids.append("POL-INJ-OUTPUT-INSPECT")
        risk_score = max(risk_score, 0.35)
        if not remediation:
            remediation = "Untrusted spans were wrapped as untrusted data; review flagged tool output."

    audit_record = {
        "type": "tool_call",
        "ts": datetime.now(UTC).isoformat(),
        "run_id": call.run_id or "",
        "agent": call.agent or "unverified",
        "tool": call.tool,
        "decision": event.get("decision", "BLOCK"),
        "reason": event.get("reason", ""),
        "args": _sanitize_args(call.args or {}),
        "resource": call.resource,
        "action": call.action,
        "classification": classification,
        "signals": signals,
        "policy_ids": policy_ids,
        "risk_score": risk_score,
        "remediation": remediation,
        "approved": event.get("approved"),
        "executed": bool(event.get("executed", False)),
        "flag": flag,
    }
    get_audit().append(audit_record)


def on_error(call: ToolCall, stage: str, exc: Exception) -> Decision:
    """Apply policy failure_mode on hook exceptions: write/egress closed, Public reads open with MONITOR."""
    policy = _safe_policy()
    fm = policy.get("failure_mode") if isinstance(policy.get("failure_mode"), dict) else _DEFAULT_FAILURE_MODE
    overrides = fm.get("overrides") if isinstance(fm.get("overrides"), dict) else {}

    mode = overrides.get(call.tool)
    if mode not in ("open", "closed"):
        if call.action == "write":
            mode = fm.get("default_write", "closed")
        elif call.action == "egress":
            mode = fm.get("default_egress", "closed")
        elif call.action == "read":
            classification = resolve_resource_info(call, policy).get("classification", "Confidential")
            if classification == "Public":
                mode = fm.get("default_read_public", "open")
            else:
                mode = "closed"
        else:
            mode = "closed"

    err_label = type(exc).__name__  # not str(exc): it can echo args/output into the audit reason
    if mode == "open":
        return Decision("MONITOR", f"fail-open ({call.action}) on {stage}() error [{err_label}]")
    return Decision("BLOCK", f"fail-closed ({call.action}) on {stage}() error [{err_label}]")

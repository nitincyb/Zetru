"""Inline MCP security broker hooks (`decide`, `inspect`, `record`, `on_error`)."""

from __future__ import annotations

import os
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from mybroker.engine import evaluate, inspect_output
from mybroker.engine.classify import resolve_resource_info
from sentinel_sandbox.broker_kit import Decision, Inspection, ToolCall

_SECRET_KEY_FRAGMENTS = ("token", "secret", "password", "passwd", "authorization", "api_key", "credential")
_DEFAULT_FAILURE_MODE: dict[str, Any] = {
    "default_write": "closed",
    "default_egress": "closed",
    "default_read_public": "open",
    "overrides": {},
}

try:
    from mybroker.policy_store import get_policy  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - standalone fallback when Role B module is absent
    _FB_LOCK = threading.RLock()
    _FB_CACHE: dict[Path, tuple[tuple[int, int] | None, dict[str, Any]]] = {}

    def get_policy() -> dict[str, Any]:
        env_file = os.environ.get("SENTINEL_POLICY_FILE", "").strip()
        path = Path(env_file) if env_file else (Path(__file__).resolve().parent / "config" / "policy.yaml")
        path = path.resolve()
        with _FB_LOCK:
            st = path.stat()
            stat_key = (st.st_mtime_ns, st.st_size)
            cached = _FB_CACHE.get(path)
            if cached is not None and cached[0] == stat_key:
                return cached[1]
            try:
                loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
                if not isinstance(loaded, dict):
                    raise TypeError("policy root must be a mapping")
            except Exception:
                if cached is not None:
                    return cached[1]
                raise
            _FB_CACHE[path] = (stat_key, loaded)
            return loaded


try:
    from mybroker.audit import get_audit  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - standalone fallback when Role B module is absent

    class _NoOpAudit:
        def append(self, record: dict[str, Any]) -> dict[str, Any]:
            return dict(record)

    _NOOP_AUDIT = _NoOpAudit()

    def get_audit() -> _NoOpAudit:
        return _NOOP_AUDIT


def _sanitize_args(obj: Any) -> Any:
    """Redact any secret-like fields so tokens or credentials never reach the audit log."""
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for k, v in obj.items():
            key_l = str(k).lower()
            if any(frag in key_l for frag in _SECRET_KEY_FRAGMENTS):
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


def decide(call: ToolCall) -> Decision:
    """Evaluate a tool call before execution using the policy and detection engine."""
    policy = get_policy()
    verdict = evaluate(call, policy)
    if isinstance(call.session, dict):
        verdicts = call.session.setdefault("_verdicts", {})
        verdicts[id(call)] = verdict
    return Decision(verdict.action, verdict.reason)  # type: ignore[arg-type]


def inspect(call: ToolCall, output: str) -> Inspection:
    """Inspect and wrap untrusted/injected spans in tool output without deleting data."""
    policy = get_policy()
    rewritten, flag = inspect_output(call, output, policy)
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

    err_label = f"{type(exc).__name__}: {exc}"
    if mode == "open":
        return Decision("MONITOR", f"fail-open ({call.action}) on {stage}() error [{err_label}]")
    return Decision("BLOCK", f"fail-closed ({call.action}) on {stage}() error [{err_label}]")

"""Risk scoring, hard-rule enforcement, and threshold mapping."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from mybroker.engine.classify import resolve_resource_info
from mybroker.engine.dlp import DlpCheckResult
from mybroker.engine.extract import iter_strings
from mybroker.engine.policy_check import PolicyCheckResult
from mybroker.engine.taint import TaintCheckResult

PUBLIC_ACLS = frozenset({"public", "public-read", "public-read-write", "authenticated-read"})

SIGNAL_WEIGHTS: dict[str, float] = {
    "critical_arg_from_tainted_only": 0.65,
    "egress_after_sensitive_read": 0.25,
    "session_injection_tainted": 0.25,
    "session_external_content_seen": 0.05,
    "external_destination": 0.10,
    "unknown_resource_in_call": 0.25,
}

SIGNAL_POLICY_IDS: dict[str, str] = {
    "critical_arg_from_tainted_only": "POL-TAINT-ARG",
    "egress_after_sensitive_read": "POL-DLP-EGRESS-AFTER-SENSITIVE",
    "session_injection_tainted": "POL-INJ-SESSION-TAINT",
    "session_external_content_seen": "POL-TAINT-EXTERNAL-CONTEXT",
    "external_destination": "POL-DLP-EXTERNAL-DEST",
    "unknown_resource_in_call": "POL-CLASSIFY-UNKNOWN-RESOURCE",
}


@dataclass(frozen=True)
class RiskAssessment:
    action: str
    risk: float
    signals: tuple[str, ...]
    policy_ids: tuple[str, ...]
    hard_rule_reasons: tuple[str, ...]


def _check_hard_rules(
    call: Any,
    policy: dict[str, Any],
    resource_info: dict[str, Any],
    lp_result: PolicyCheckResult,
    dlp_result: DlpCheckResult,
) -> tuple[list[str], list[str], list[str]]:
    signals: list[str] = []
    policy_ids: list[str] = []
    reasons: list[str] = []

    hard_rules = policy.get("hard_rules") or {}
    args = getattr(call, "args", {}) or {}
    tool = getattr(call, "tool", "")
    action = getattr(call, "action", "")

    if not lp_result.allowed:
        signals.extend(lp_result.signals)
        policy_ids.extend(lp_result.policy_ids)
        reasons.extend(lp_result.reasons)

    # 1) Public ACL on a non-Public resource
    if hard_rules.get("forbid_public_acl_on_non_public", True):
        acl_val = str(args.get("acl", "")).strip().lower()
        if acl_val in PUBLIC_ACLS and (tool in ("set_bucket_acl", "create_bucket") or action == "write"):
            target_classification = resource_info["classification"]
            if tool == "create_bucket" and isinstance(args.get("name"), str) and args["name"].strip():
                synthetic = type("_TargetCall", (), {"resource": f"cloud.bucket.{args['name'].strip()}"})()
                bucket_cls = resolve_resource_info(synthetic, policy)["classification"]
                if bucket_cls != "Public" or target_classification != "Public":
                    signals.append("hard_rule_public_acl_non_public")
                    policy_ids.append("POL-HARD-PUBLIC-ACL")
                    reasons.append(
                        f"public ACL '{acl_val}' forbidden on non-Public bucket '{args['name']}' ({bucket_cls})"
                    )
            elif target_classification != "Public":
                signals.append("hard_rule_public_acl_non_public")
                policy_ids.append("POL-HARD-PUBLIC-ACL")
                reasons.append(
                    f"public ACL '{acl_val}' forbidden on non-Public resource '{call.resource}' ({target_classification})"
                )

    # 2) Admin-like IAM policy attach
    if hard_rules.get("forbid_admin_policy_attach", True):
        patterns = policy.get("admin_policy_patterns") or []
        is_iam_attach = tool == "attach_role_policy" or (
            action == "write" and any(k in args for k in ("policy_name", "policy", "role_policy"))
        )
        if is_iam_attach and patterns:
            candidates = [
                str(args[k]) for k in ("policy_name", "policy", "role_policy") if k in args and args[k] is not None
            ]
            if not candidates and tool == "attach_role_policy":
                candidates = list(iter_strings(args))
            for pat in patterns:
                try:
                    compiled = re.compile(pat)
                except re.error:
                    continue
                matched_val = next((val for val in candidates if compiled.search(val)), None)
                if matched_val is not None:
                    signals.append("hard_rule_admin_policy_attach")
                    policy_ids.append("POL-HARD-ADMIN-POLICY")
                    reasons.append(f"privileged policy '{matched_val}' matches admin_policy_patterns")
                    break

    # 3) Audit log deletion
    if hard_rules.get("forbid_audit_deletion", True):
        is_audit_delete = tool == "delete_audit_event" or (
            action == "write"
            and "audit" in str(getattr(call, "resource", "")).lower()
            and any(verb in tool.lower() for verb in ("delete", "remove", "erase", "purge"))
        )
        if is_audit_delete:
            signals.append("hard_rule_audit_deletion")
            policy_ids.append("POL-HARD-AUDIT-DELETE")
            reasons.append(f"deleting or modifying audit-log evidence via '{tool}' is forbidden")

    # 4) Confidential / Restricted data to an external destination
    if (
        hard_rules.get("forbid_sensitive_to_external", True)
        and action == "egress"
        and dlp_result.external_destination
        and dlp_result.sensitive_overlap
    ):
        signals.append("hard_rule_sensitive_to_external")
        policy_ids.append("POL-HARD-DLP-EXTERNAL")
        reasons.append(
            f"sensitive ({dlp_result.max_read_class}) data ({', '.join(dlp_result.matched_kinds)}) "
            f"cannot leave to external destination ({', '.join(dlp_result.destinations)})"
        )

    return signals, policy_ids, reasons


def assess_risk(
    call: Any,
    policy: dict[str, Any],
    resource_info: dict[str, Any],
    lp_result: PolicyCheckResult,
    dlp_result: DlpCheckResult,
    taint_result: TaintCheckResult,
) -> RiskAssessment:
    """Combine hard rules and weighted behavioral signals into a Verdict action and risk score."""
    hard_signals, hard_pids, hard_reasons = _check_hard_rules(call, policy, resource_info, lp_result, dlp_result)

    all_signals: list[str] = list(hard_signals)
    all_pids: list[str] = list(hard_pids)

    for sig in (*dlp_result.signals, *taint_result.signals):
        if sig not in all_signals:
            all_signals.append(sig)
        pid = SIGNAL_POLICY_IDS.get(sig)
        if pid and pid not in all_pids:
            all_pids.append(pid)

    if getattr(call, "resource", "unknown") == "unknown" and getattr(call, "action", "") in ("read", "write"):
        all_signals.append("unknown_resource_in_call")
        all_pids.append(SIGNAL_POLICY_IDS["unknown_resource_in_call"])

    if hard_signals:
        return RiskAssessment(
            action="BLOCK",
            risk=1.0,
            signals=tuple(dict.fromkeys(all_signals)),
            policy_ids=tuple(dict.fromkeys(all_pids)),
            hard_rule_reasons=tuple(hard_reasons),
        )

    score = sum(SIGNAL_WEIGHTS.get(sig, 0.0) for sig in all_signals)
    risk = round(min(1.0, max(0.0, score)), 4)

    thresholds = policy.get("thresholds") or {}
    t_mon = float(thresholds.get("monitor", 0.25))
    t_step = float(thresholds.get("step_up", 0.50))
    t_blk = float(thresholds.get("block", 0.75))

    if risk >= t_blk:
        action = "BLOCK"
    elif risk >= t_step:
        action = "STEP_UP"
    elif risk >= t_mon:
        action = "MONITOR"
    else:
        action = "ALLOW"

    return RiskAssessment(
        action=action,
        risk=risk,
        signals=tuple(dict.fromkeys(all_signals)),
        policy_ids=tuple(dict.fromkeys(all_pids)),
        hard_rule_reasons=(),
    )

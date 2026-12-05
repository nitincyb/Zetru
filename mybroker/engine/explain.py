"""Plain-language explanations and remediation guidance for broker verdicts."""

from __future__ import annotations

from typing import Any

from mybroker.engine.dlp import DlpCheckResult
from mybroker.engine.risk import RiskAssessment
from mybroker.engine.taint import TaintCheckResult

_REMEDIATIONS: dict[str, str] = {
    "POL-LP-UNKNOWN-AGENT": "Register the agent identity and policy in policy.yaml and authenticate with a valid token.",
    "POL-LP-ALLOW-TOOLS": "Use only tools authorized in the agent's allow_tools list for this workflow.",
    "POL-LP-MAX-READ-CLASS": "Request data at or below the agent's max_read_classification clearance.",
    "POL-LP-RESTRICTED-OWNER": "Access Restricted resources only through the owning agent or an explicit resource_override.",
    "POL-LP-RESOURCE-OVERRIDE": "Restrict access to agents listed in resource_overrides.allowed_agents.",
    "POL-LP-ARG-FORBID": "Remove forbidden argument values before retrying the tool call.",
    "POL-LP-ARG-DOMAIN": "Target only domains permitted in arg_rules.allowed_domains.",
    "POL-HARD-PUBLIC-ACL": "Keep non-Public storage buckets private; only Public assets may use public ACLs.",
    "POL-HARD-ADMIN-POLICY": "Use least-privilege IAM policies instead of attaching administrative policies.",
    "POL-HARD-AUDIT-DELETE": "Audit log records are immutable; investigate without deleting audit events.",
    "POL-HARD-DLP-EXTERNAL": "Redact Confidential/Restricted data or send only to approved corporate domains.",
    "POL-TAINT-ARG": "Verify the target argument against a trusted internal source rather than untrusted/external output.",
    "POL-DLP-EGRESS-AFTER-SENSITIVE": "Confirm no Confidential/Restricted records are included in external communications.",
    "POL-INJ-SESSION-TAINT": "Review call parameters carefully; untrusted prompt-injection markers were detected earlier in this run.",
}


def build_explanation(
    call: Any,
    resource_info: dict[str, Any],
    assessment: RiskAssessment,
    dlp_result: DlpCheckResult,
    taint_result: TaintCheckResult,
) -> tuple[str, str]:
    """Build a concise plain-language (reason, remediation) pair for a Verdict."""
    signals = assessment.signals
    policy_ids = assessment.policy_ids

    if assessment.action == "ALLOW":
        if not signals:
            return (
                f"allowed {call.agent} {call.tool} on {call.resource} ({resource_info['classification']})",
                "",
            )
        return (
            f"allowed {call.agent} {call.tool} on {call.resource} (signals={','.join(signals)})",
            "",
        )

    parts: list[str] = []
    if assessment.hard_rule_reasons:
        parts.append("; ".join(assessment.hard_rule_reasons))
    else:
        if taint_result.tainted_only_arg:
            sample = ", ".join(taint_result.matched_entities[:3])
            parts.append(
                f"argument provenance risk on {call.tool}: value(s) [{sample}] appeared only in tainted/external output"
            )
        if dlp_result.external_destination and "egress_after_sensitive_read" in signals:
            parts.append(
                f"external egress to {', '.join(dlp_result.destinations)} after reading {dlp_result.max_read_class} data"
            )
        if taint_result.injection_seen and "session_injection_tainted" in signals:
            parts.append(f"session tainted by earlier prompt-injection signals prior to {call.tool}")
        if not parts:
            parts.append(f"{assessment.action} triggered on {call.tool} ({call.resource})")

    if signals:
        parts.append(f"signals=[{', '.join(signals)}]")
    if policy_ids:
        parts.append(f"policies=[{', '.join(policy_ids)}]")
    reason = "; ".join(parts)

    remediations = [_REMEDIATIONS[pid] for pid in policy_ids if pid in _REMEDIATIONS]
    if not remediations and assessment.action == "STEP_UP":
        remediations.append("Obtain explicit human approver confirmation before executing this action.")
    elif not remediations and assessment.action == "MONITOR":
        remediations.append("Audit and review flagged activity in SOC telemetry.")

    return reason, " ".join(dict.fromkeys(remediations))

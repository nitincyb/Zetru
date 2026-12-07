"""Detection and decision engine entrypoints for the inline MCP security broker."""

from __future__ import annotations

from typing import Any

from mybroker.contract import Verdict
from mybroker.engine.classify import resolve_resource_info
from mybroker.engine.dlp import check_egress_dlp, observe_executed_egress, observe_read_output
from mybroker.engine.explain import build_explanation
from mybroker.engine.injection import scan_output, wrap_suspicious_spans
from mybroker.engine.policy_check import check_least_privilege
from mybroker.engine.risk import assess_risk
from mybroker.engine.taint import (
    check_argument_taint,
    observe_call_args_as_trusted,
    observe_output_provenance,
)


def evaluate(call: Any, policy: dict[str, Any]) -> Verdict:
    """Evaluate a ToolCall before execution and return a Verdict."""
    resource_info = resolve_resource_info(call, policy)
    lp_result = check_least_privilege(call, policy, resource_info)
    dlp_result = check_egress_dlp(call, policy)
    taint_result = check_argument_taint(call, external_egress=dlp_result.external_destination)

    # Record caller-supplied read args as trusted only after least-privilege passes,
    # so blocked probes do not pollute provenance state.
    if lp_result.allowed:
        observe_call_args_as_trusted(call)

    assessment = assess_risk(call, policy, resource_info, lp_result, dlp_result, taint_result)
    reason, remediation = build_explanation(call, resource_info, assessment, dlp_result, taint_result)

    return Verdict(
        action=assessment.action,
        reason=reason,
        signals=assessment.signals,
        policy_ids=assessment.policy_ids,
        risk=assessment.risk,
        remediation=remediation,
    )


MAX_SCAN_CHARS = 256 * 1024


def inspect_output(call: Any, output: str, policy: dict[str, Any]) -> tuple[str, str | None]:
    """Inspect a tool's output for injections, update DLP/taint/egress state, and wrap suspicious spans."""
    # Bound scan cost: what we cannot scan, we do not pass on.
    withheld = max(0, len(output) - MAX_SCAN_CHARS)
    output = output[:MAX_SCAN_CHARS]
    resource_info = resolve_resource_info(call, policy)
    scan = scan_output(output, policy)

    observe_read_output(call, output, resource_info, injection_spans=scan.spans)
    observe_executed_egress(call, policy)
    observe_output_provenance(call, output, resource_info, scan)

    notes: list[str] = []
    rewritten = output
    if scan.suspicious:
        rewritten = wrap_suspicious_spans(output, scan.spans)
        notes.append(f"prompt injection signals detected in {call.tool} output: {', '.join(scan.signals)}")
    if withheld:
        rewritten += f"\n[{withheld} characters withheld by broker: output exceeds the scan limit]"
        notes.append(f"{call.tool} output truncated by {withheld} characters (scan limit)")
    return rewritten, "; ".join(notes) or None


__all__ = ["evaluate", "inspect_output"]

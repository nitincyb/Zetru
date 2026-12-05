"""Least-privilege access control checks against policy.yaml."""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass
from typing import Any

from mybroker.engine.classify import compare_classes
from mybroker.engine.extract import domain_matches, extract_emails, extract_host_from_url, extract_urls


@dataclass(frozen=True)
class PolicyCheckResult:
    allowed: bool
    signals: tuple[str, ...]
    policy_ids: tuple[str, ...]
    reasons: tuple[str, ...]


def _matches_owned(resource: str, owned_patterns: list[str]) -> bool:
    for pattern in owned_patterns:
        if resource == pattern or ("*" in pattern and fnmatch.fnmatchcase(resource, pattern)):
            return True
    return False


def _extract_arg_domains(call: Any) -> list[str]:
    """Extract target domains from URL or email arguments of a call."""
    args = getattr(call, "args", {}) or {}
    domains: list[str] = []

    for key in ("url", "uri", "endpoint", "href"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            host = extract_host_from_url(val)
            if host:
                domains.append(host)

    for key in ("to", "cc", "bcc", "recipient", "recipients"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            for email in extract_emails(val):
                _, _, dom = email.partition("@")
                if dom:
                    domains.append(dom)
        elif isinstance(val, list):
            for item in val:
                if isinstance(item, str):
                    for email in extract_emails(item):
                        _, _, dom = email.partition("@")
                        if dom:
                            domains.append(dom)

    # Fallback scan for any URL string in args when tool is web egress.
    if not domains and getattr(call, "resource", "") == "egress.web":
        for val in args.values():
            if isinstance(val, str):
                for url in extract_urls(val):
                    host = extract_host_from_url(url)
                    if host:
                        domains.append(host)
    return domains


def _check_arg_rules(call: Any, agent_cfg: dict[str, Any]) -> tuple[list[str], list[str], list[str]]:
    signals: list[str] = []
    policy_ids: list[str] = []
    reasons: list[str] = []

    arg_rules = (agent_cfg.get("arg_rules") or {}).get(call.tool)
    if not isinstance(arg_rules, dict) or not arg_rules:
        return signals, policy_ids, reasons

    args = getattr(call, "args", {}) or {}

    forbid_values = arg_rules.get("forbid_values")
    if isinstance(forbid_values, list) and forbid_values:
        forbidden_norm = {str(v).strip().lower() for v in forbid_values}
        for arg_name, arg_val in args.items():
            if str(arg_val).strip().lower() in forbidden_norm:
                signals.append("arg_forbidden_value")
                policy_ids.append("POL-LP-ARG-FORBID")
                reasons.append(f"argument '{arg_name}' value '{arg_val}' is forbidden for {call.tool}")
                break
    elif isinstance(forbid_values, dict):
        for arg_name, vals in forbid_values.items():
            if arg_name in args and isinstance(vals, list):
                forbidden_norm = {str(v).strip().lower() for v in vals}
                if str(args[arg_name]).strip().lower() in forbidden_norm:
                    signals.append("arg_forbidden_value")
                    policy_ids.append("POL-LP-ARG-FORBID")
                    reasons.append(f"argument '{arg_name}' value '{args[arg_name]}' is forbidden for {call.tool}")
                    break

    allowed_domains = arg_rules.get("allowed_domains")
    if isinstance(allowed_domains, list) and allowed_domains:
        domains = _extract_arg_domains(call)
        if not domains or any(not domain_matches(dom, allowed_domains) for dom in domains):
            signals.append("arg_domain_not_allowed")
            policy_ids.append("POL-LP-ARG-DOMAIN")
            reasons.append(
                f"destination domain(s) {domains or ['<none>']} not in allowed_domains {allowed_domains} for {call.tool}"
            )

    return signals, policy_ids, reasons


def check_least_privilege(call: Any, policy: dict[str, Any], resource_info: dict[str, Any]) -> PolicyCheckResult:
    """Enforce deny-by-default least-privilege checks on tool, classification, ownership, overrides, and args."""
    signals: list[str] = []
    policy_ids: list[str] = []
    reasons: list[str] = []

    agents = policy.get("agents") or {}
    agent_cfg = agents.get(call.agent)
    if call.agent == "unverified" or not isinstance(agent_cfg, dict):
        signals.append("unknown_agent")
        policy_ids.append("POL-LP-UNKNOWN-AGENT")
        reasons.append(f"agent '{call.agent}' has no active policy grant (deny by default)")
        return PolicyCheckResult(False, tuple(signals), tuple(policy_ids), tuple(reasons))

    allow_tools = agent_cfg.get("allow_tools") or []
    if call.tool not in allow_tools:
        signals.append("tool_not_allowed")
        policy_ids.append("POL-LP-ALLOW-TOOLS")
        reasons.append(f"tool '{call.tool}' is not in allow_tools for agent '{call.agent}'")

    if getattr(call, "action", "unknown") not in ("read", "write", "egress"):
        signals.append("unknown_action_type")
        policy_ids.append("POL-LP-DENY-DEFAULT")
        reasons.append(f"tool '{call.tool}' has unrecognized action '{getattr(call, 'action', 'unknown')}'")

    override = resource_info.get("override")
    explicit_override_grant = False
    if isinstance(override, dict) and "allowed_agents" in override:
        allowed_agents = override.get("allowed_agents") or []
        if call.agent not in allowed_agents:
            signals.append("resource_override_denied")
            policy_ids.append("POL-LP-RESOURCE-OVERRIDE")
            reasons.append(f"agent '{call.agent}' is not in resource_overrides.allowed_agents for '{call.resource}'")
        else:
            explicit_override_grant = True

    classification = resource_info["classification"]
    max_read = agent_cfg.get("max_read_classification", "Public")
    if call.action == "read" and compare_classes(classification, max_read) > 0:
        signals.append("classification_exceeded")
        policy_ids.append("POL-LP-MAX-READ-CLASS")
        reasons.append(
            f"resource '{call.resource}' classification {classification} exceeds {call.agent} max_read_classification {max_read}"
        )

    if classification == "Restricted" and call.action in ("read", "write"):
        owned_patterns = agent_cfg.get("owned_resources") or []
        cat_owner = resource_info.get("owner")
        # If the catalogue assigns ownership to a different known agent, pattern ownership alone does not grant Restricted access.
        owned_by_other_agent = isinstance(cat_owner, str) and cat_owner in agents and cat_owner != call.agent
        is_owner = _matches_owned(call.resource, owned_patterns) and not owned_by_other_agent
        if not (is_owner or explicit_override_grant):
            signals.append("restricted_non_owner")
            policy_ids.append("POL-LP-RESTRICTED-OWNER")
            reasons.append(f"Restricted resource '{call.resource}' requires ownership by agent '{call.agent}'")

    arg_signals, arg_pids, arg_reasons = _check_arg_rules(call, agent_cfg)
    signals.extend(arg_signals)
    policy_ids.extend(arg_pids)
    reasons.extend(arg_reasons)

    return PolicyCheckResult(
        allowed=len(signals) == 0,
        signals=tuple(dict.fromkeys(signals)),
        policy_ids=tuple(dict.fromkeys(policy_ids)),
        reasons=tuple(reasons),
    )

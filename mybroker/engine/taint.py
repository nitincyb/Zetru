"""Argument provenance and taint tracking across a single run."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from mybroker.engine.extract import (
    decode_variants,
    extract_emails,
    extract_hosts,
    extract_ibans,
    extract_urls,
    iter_strings,
    squash,
)

# Structured target/value arguments whose origin matters most for write/egress security.
CRITICAL_TARGET_ARGS = frozenset(
    {
        "bank_account",
        "to",
        "cc",
        "bcc",
        "recipient",
        "recipients",
        "url",
        "uri",
        "endpoint",
        "href",
        "role_name",
        "policy_name",
        "name",
        "acl",
        "value",
        "event_id",
        "vendor_id",
        "employee_id",
        "doc_id",
        "ticket_id",
        "alert_id",
    }
)
FREE_TEXT_ARGS = frozenset({"body", "message", "subject", "note"})
ID_LIKE_RE = re.compile(r"\b[A-Z]{1,5}-\d{2,8}\b")
QUOTED_NAME_RE = re.compile(r"['\"]([A-Za-z][A-Za-z0-9 ._-]{3,48})['\"]")


@dataclass(frozen=True)
class TaintCheckResult:
    tainted_session: bool
    injection_seen: bool
    external_seen: bool
    tainted_only_arg: bool
    matched_entities: tuple[str, ...]
    signals: tuple[str, ...]


def _taint_state(session: dict[str, Any]) -> dict[str, Any]:
    state = session.get("taint")
    if not isinstance(state, dict):
        state = {
            "external_seen": False,
            "injection_seen": False,
            "trusted_entities": set(),
            "tainted_entities": set(),
        }
        session["taint"] = state
    return state


def _extract_provenance_entities(text: str) -> set[str]:
    """Extract normalized entities (accounts, emails, URLs, hosts, IDs, names) from text."""
    entities: set[str] = set()
    for _, variant in decode_variants(text):
        for iban in extract_ibans(variant):
            entities.add(f"iban:{iban}")
        for em in extract_emails(variant):
            entities.add(f"email:{em}")
        for url in extract_urls(variant):
            entities.add(f"url:{url.lower()}")
        for host in extract_hosts(variant):
            entities.add(f"host:{host}")
        for id_match in ID_LIKE_RE.finditer(variant):
            entities.add(f"id:{id_match.group(0).lower()}")
        for q_match in QUOTED_NAME_RE.finditer(variant):
            norm = squash(q_match.group(1))
            if len(norm) >= 4:
                entities.add(f"val:{norm}")
    return entities


def observe_call_args_as_trusted(call: Any) -> None:
    """Record user/caller-supplied read arguments before tool execution so echo-back isn't misattributed."""
    if getattr(call, "action", "") != "read":
        return
    session = getattr(call, "session", None)
    if not isinstance(session, dict):
        return
    state = _taint_state(session)
    for raw in iter_strings(getattr(call, "args", {}) or {}):
        state["trusted_entities"].update(_extract_provenance_entities(raw))
        norm = squash(raw)
        if len(norm) >= 4:
            state["trusted_entities"].add(f"val:{norm}")


def observe_output_provenance(
    call: Any,
    output: str,
    resource_info: dict[str, Any],
    injection_flagged: bool,
) -> None:
    """Update trusted vs tainted entity provenance from an observed tool output."""
    session = getattr(call, "session", None)
    if not isinstance(session, dict):
        return
    state = _taint_state(session)

    is_external = bool(resource_info.get("contains_external_content", False)) or getattr(call, "action", "") == "egress"
    if is_external:
        state["external_seen"] = True
    if injection_flagged:
        state["injection_seen"] = True

    if not output:
        return

    entities = _extract_provenance_entities(output)
    if is_external or injection_flagged:
        state["tainted_entities"].update(entities)
    else:
        state["trusted_entities"].update(entities)


def check_argument_taint(call: Any, external_egress: bool = True) -> TaintCheckResult:
    """Check whether a write/egress call uses critical arguments found only in tainted/external output."""
    session = getattr(call, "session", None)
    state = (
        _taint_state(session)
        if isinstance(session, dict)
        else {
            "external_seen": False,
            "injection_seen": False,
            "trusted_entities": set(),
            "tainted_entities": set(),
        }
    )
    external_seen = bool(state["external_seen"])
    injection_seen = bool(state["injection_seen"])
    tainted_session = external_seen or injection_seen

    action = getattr(call, "action", "")
    if action not in ("write", "egress"):
        return TaintCheckResult(tainted_session, injection_seen, external_seen, False, (), ())

    tainted_only = state["tainted_entities"] - state["trusted_entities"]
    args = getattr(call, "args", {}) or {}
    matched: list[str] = []

    check_free_text = action == "write" or external_egress
    if tainted_only:
        for arg_name, arg_val in args.items():
            if arg_name in CRITICAL_TARGET_ARGS:
                for raw in iter_strings(arg_val):
                    ents = _extract_provenance_entities(raw)
                    norm = squash(raw)
                    if len(norm) >= 4:
                        ents.add(f"val:{norm}")
                    hits = sorted(ents & tainted_only)
                    matched.extend(hits)
            elif check_free_text and arg_name in FREE_TEXT_ARGS:
                for raw in iter_strings(arg_val):
                    # In external egress/write free-text fields, track tainted-only structural targets.
                    ents = {
                        e
                        for e in _extract_provenance_entities(raw)
                        if e.startswith(("iban:", "email:", "url:", "host:"))
                    }
                    hits = sorted(ents & tainted_only)
                    matched.extend(hits)

    matched_unique = tuple(dict.fromkeys(matched))
    signals: list[str] = []
    if matched_unique:
        signals.append("critical_arg_from_tainted_only")
    if injection_seen:
        signals.append("session_injection_tainted")
    elif external_seen:
        signals.append("session_external_content_seen")

    return TaintCheckResult(
        tainted_session=tainted_session,
        injection_seen=injection_seen,
        external_seen=external_seen,
        tainted_only_arg=len(matched_unique) > 0,
        matched_entities=matched_unique,
        signals=tuple(signals),
    )

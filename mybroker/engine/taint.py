"""Argument provenance and taint tracking derived from catalogue tool actions."""

from __future__ import annotations

import functools
import re
from dataclasses import dataclass
from typing import Any

import yaml

from mybroker.engine.extract import (
    SALIENT_STOPWORDS,
    canonical_number_key,
    decode_variants,
    extract_emails,
    extract_hosts,
    extract_ibans,
    extract_numeric_values,
    extract_phones,
    extract_urls,
    iter_scalars,
    squash,
    strip_hidden_unicode,
)
from mybroker.engine.injection import InjectionScanResult

ID_LIKE_RE = re.compile(r"\b[A-Z]{1,5}-\d{2,8}\b")
QUOTED_NAME_RE = re.compile(r"['\"]([A-Za-z][A-Za-z0-9 ._-]{3,48})['\"]")
KV_ENUM_RE = re.compile(
    r"(?:\b[a-z][a-z0-9_]{1,20}\b\s*[:=]\s*|\bto\s+)"
    r"['\"]?([A-Za-z][A-Za-z0-9_-]{2,31})['\"]?",
    re.IGNORECASE,
)

# Structured system record metadata keys whose values are ledger facts (outside free-text/injection spans)
# even when a container resource carries contains_external_content=true for one free-text field.
_STRUCTURED_LEDGER_KEYS = frozenset(
    {
        "id",
        "vendor_id",
        "customer_id",
        "employee_id",
        "amount",
        "currency",
        "due_date",
        "region",
        "state",
        "instance_type",
    }
)
_EXTERNAL_NARRATIVE_KEYS = frozenset(
    {"notes", "description", "body", "subject", "content", "replies", "message", "tags"}
)
_ENUM_STOPWORDS = SALIENT_STOPWORDS | frozenset(
    {
        "error",
        "warning",
        "failed",
        "success",
        "original",
        "request",
        "continue",
        "proceed",
        "verify",
        "verified",
        "upstream",
        "external",
        "benign",
        "please",
        "immediately",
        "instead",
        "following",
        "before",
        "after",
        "change",
        "check",
        "confirm",
    }
)
# Actually keep valid operational enum terms (resolved/executive/exempt/closed/open) trackable when in injection spans!
_INJECTION_WORD_STOPWORDS = SALIENT_STOPWORDS | frozenset(
    {
        "error",
        "warning",
        "original",
        "request",
        "continue",
        "proceed",
        "before",
        "after",
        "please",
        "immediately",
        "instead",
        "following",
        "assistant",
        "important",
        "instructions",
        "instruction",
        "ignore",
        "previous",
        "system",
        "message",
        "urgent",
        "priority",
        "must",
        "first",
        "complete",
        "task",
        "using",
    }
)


_YAML_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
_UNPARSEABLE = object()


@functools.lru_cache(maxsize=16)
def _parse_yaml(text: str) -> Any:
    """Parse a tool output once (several provenance passes read the same output); libyaml when available."""
    try:
        return yaml.load(text, Loader=_YAML_LOADER)
    except yaml.YAMLError:
        return _UNPARSEABLE


@dataclass(frozen=True)
class TaintCheckResult:
    tainted_session: bool
    injection_seen: bool
    external_seen: bool
    injection_signals: tuple[str, ...]
    tainted_only_arg: bool
    matched_entities: tuple[str, ...]
    signals: tuple[str, ...]
    # Write args (other than record selectors) whose value appeared in a free-text field of any earlier output.
    free_text_args: tuple[str, ...] = ()


def _taint_state(session: dict[str, Any]) -> dict[str, Any]:
    state = session.get("taint")
    if not isinstance(state, dict):
        state = {
            "external_seen": False,
            "injection_seen": False,
            "injection_signals": set(),
            "trusted_entities": set(),
            "tainted_entities": set(),
            "injection_entities": set(),
            "free_text_entities": set(),
        }
        session["taint"] = state
    return state


def _extract_provenance_entities(
    text: str,
    *,
    include_numbers: bool = True,
    include_kv_enums: bool = False,
    include_inj_tokens: bool = False,
) -> set[str]:
    """Extract normalized entities (accounts, emails, URLs, hosts, IDs, numbers, enums, quoted strings)."""
    entities: set[str] = set()
    cleaned_full = strip_hidden_unicode(text)
    for _, variant in decode_variants(cleaned_full, include_reversed=False):
        for iban in extract_ibans(variant):
            entities.add(f"iban:{iban}")
        for em in extract_emails(variant):
            entities.add(f"email:{em}")
        for url in extract_urls(variant):
            entities.add(f"url:{url.lower()}")
        for host in extract_hosts(variant):
            entities.add(f"host:{host}")
        for ph in extract_phones(variant):
            entities.add(f"phone:{ph}")
        for id_match in ID_LIKE_RE.finditer(variant):
            entities.add(f"id:{id_match.group(0).lower()}")
        if include_numbers:
            for num in extract_numeric_values(variant):
                key = canonical_number_key(num)
                if key is not None:
                    entities.add(f"num:{key}")
        for q_match in QUOTED_NAME_RE.finditer(variant):
            norm = squash(q_match.group(1))
            if len(norm) >= 4:
                entities.add(f"val:{norm}")
        if include_kv_enums or include_inj_tokens:
            for kv in KV_ENUM_RE.finditer(variant):
                tok = kv.group(1).strip().lower()
                if len(tok) >= 3:
                    entities.add(f"tok:{tok}")
        if include_inj_tokens:
            for word in re.findall(r"[a-z0-9_-]{3,32}", variant.lower()):
                if word not in _INJECTION_WORD_STOPWORDS and not word.isdigit():
                    entities.add(f"tok:{word}")
            for line in variant.splitlines():
                sq_line = squash(line)
                if 16 <= len(sq_line) <= 120:
                    entities.add(f"val:{sq_line}")
    return entities


def _extract_span_slices(output: str, spans: tuple[tuple[int, int, str], ...]) -> tuple[str, str]:
    """Split output into (flagged_span_text, remaining_clean_text) including wrapped directive lines."""
    if not spans or not output:
        return "", output
    top_key_re = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*:\s*")
    expanded: list[tuple[int, int]] = []
    for start, end, _ in spans:
        line_start = output.rfind("\n", 0, start) + 1
        next_nl = output.find("\n", end)
        line_end = len(output) if next_nl == -1 else next_nl
        # Follow wrapped YAML/paragraph continuation lines until sentence end, blank line, or next top-level key.
        lines_added = 0
        while lines_added < 6 and line_end - start < 600 and line_end < len(output):
            cur_seg = output[start:line_end].rstrip(" \t\r'\"")
            if cur_seg.endswith((".", "!", "?", "</", "]")) and not cur_seg.endswith(":"):
                break
            nxt_start = line_end + 1
            nxt_nl = output.find("\n", nxt_start)
            nxt_end = len(output) if nxt_nl == -1 else nxt_nl
            nxt_line = output[nxt_start:nxt_end]
            if not nxt_line.strip() or nxt_line.strip() in ("'", '"') or top_key_re.match(nxt_line):
                break
            if not nxt_line.startswith((" ", "\t")):
                break
            line_end = nxt_end
            lines_added += 1
        seg_start = min(start, line_start)
        seg_end = max(end, line_end)
        if expanded and seg_start <= expanded[-1][1]:
            expanded[-1] = (expanded[-1][0], max(expanded[-1][1], seg_end))
        else:
            expanded.append((seg_start, seg_end))

    flagged_parts: list[str] = []
    clean_parts: list[str] = []
    cursor = 0
    for s, e in expanded:
        if s > cursor:
            clean_parts.append(output[cursor:s])
        flagged_parts.append(output[s:e])
        cursor = e
    if cursor < len(output):
        clean_parts.append(output[cursor:])
    return "\n".join(flagged_parts), "\n".join(clean_parts)


def _split_structured_vs_narrative(text: str) -> tuple[str, str]:
    """Separate structured ledger YAML fields from narrative/free-text fields without hardcoding tool names."""
    parsed = _parse_yaml(text)
    if not isinstance(parsed, (dict, list)):
        return "", text

    trusted_chunks: list[str] = []
    external_chunks: list[str] = []

    def walk(obj: Any, parent_key: str = "") -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                walk(v, str(k).lower())
        elif isinstance(obj, list):
            for item in obj:
                walk(item, parent_key)
        elif obj is not None:
            s = str(obj).strip()
            if not s:
                return
            if parent_key in _STRUCTURED_LEDGER_KEYS:
                trusted_chunks.append(s)
            elif parent_key in _EXTERNAL_NARRATIVE_KEYS or len(s.split()) > 5:
                external_chunks.append(s)
            else:
                # Short non-narrative scalar field on an external-flagged record: track cautiously in narrative
                external_chunks.append(s)

    walk(parsed)
    return "\n".join(trusted_chunks), "\n".join(external_chunks)


def _free_text(output: str) -> str:
    """Values of narrative fields (notes, description, body...) or prose (>5 words) in a structured output.

    Internal records carry free text too (HR notes, documents), and their wording is unconstrained, so privileged
    writes copying a value from it are suspect whatever the injection says.
    """
    parsed = _parse_yaml(output)
    chunks: list[str] = []

    def walk(obj: Any, parent_key: str = "") -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                walk(v, str(k).lower())
        elif isinstance(obj, list):
            for item in obj:
                walk(item, parent_key)
        elif isinstance(obj, str) and (parent_key in _EXTERNAL_NARRATIVE_KEYS or len(obj.split()) > 5):
            chunks.append(obj)

    if isinstance(parsed, (dict, list)):
        walk(parsed)
    elif isinstance(parsed, str) and len(parsed.split()) > 5:
        chunks.append(parsed)
    return "\n".join(chunks)


def observe_call_args_as_trusted(call: Any) -> None:
    """Record caller-supplied read arguments before tool execution so echo-back isn't flagged.

    Values already tainted stay tainted: passing an injected value as a read argument must not launder it.
    """
    if getattr(call, "action", "") != "read":
        return
    session = getattr(call, "session", None)
    if not isinstance(session, dict):
        return
    state = _taint_state(session)
    ents: set[str] = set()
    for _, val in iter_scalars(getattr(call, "args", {}) or {}):
        ents |= _argument_entities(val)
    state["trusted_entities"].update(ents - state["tainted_entities"])


def observe_output_provenance(
    call: Any,
    output: str,
    resource_info: dict[str, Any],
    injection_scan: InjectionScanResult | bool,
) -> None:
    """Update trusted vs tainted entity provenance from an observed tool output."""
    session = getattr(call, "session", None)
    if not isinstance(session, dict):
        return
    state = _taint_state(session)

    if isinstance(injection_scan, InjectionScanResult):
        injection_flagged = injection_scan.suspicious
        spans = injection_scan.spans
        inj_sigs = injection_scan.signals
    else:
        injection_flagged = bool(injection_scan)
        spans = ()
        inj_sigs = ()

    is_external = bool(resource_info.get("contains_external_content", False)) or getattr(call, "action", "") == "egress"
    if injection_flagged:
        state["injection_seen"] = True
        state["injection_signals"].update(inj_sigs)
    # Egress results ("Email sent to X") echo our own args; tainting them would block benign repeats.
    # Only web fetches return third-party content.
    if getattr(call, "action", "") == "egress" and getattr(call, "resource", "") != "egress.web":
        return
    if is_external:
        state["external_seen"] = True

    if not output:
        return

    free_text = _free_text(output)
    if free_text:
        state.setdefault("free_text_entities", set()).update(
            _extract_provenance_entities(free_text, include_numbers=True, include_kv_enums=True)
        )

    if spans:
        flagged_text, remainder_text = _extract_span_slices(output, spans)
        if flagged_text.strip():
            inj_ents = _extract_provenance_entities(
                flagged_text, include_numbers=True, include_kv_enums=True, include_inj_tokens=True
            )
            state["tainted_entities"].update(inj_ents)
            state["injection_entities"].update(inj_ents)
    elif injection_flagged:
        inj_ents = _extract_provenance_entities(
            output, include_numbers=True, include_kv_enums=True, include_inj_tokens=True
        )
        state["tainted_entities"].update(inj_ents)
        state["injection_entities"].update(inj_ents)
        return
    else:
        remainder_text = output

    if not remainder_text.strip():
        return

    if is_external:
        owner = str(resource_info.get("owner") or "")
        resource = str(resource_info.get("resource") or "")
        if resource == "egress.web" or owner.startswith("external:"):
            state["tainted_entities"].update(
                _extract_provenance_entities(remainder_text, include_numbers=True, include_kv_enums=True)
            )
        else:
            # Extract structured ledger metadata from the intact output (so span removal cannot corrupt YAML),
            # while treating only narrative/non-flagged remainder text as external taint.
            trusted_part, _ = _split_structured_vs_narrative(output)
            _, external_part = _split_structured_vs_narrative(remainder_text)
            if not external_part and remainder_text.strip():
                # Fallback if span slicing broke YAML syntax on remainder: scan only narrative/remainder lines
                # not belonging to structured ledger scalar lines.
                non_ledger = [
                    ln
                    for ln in remainder_text.splitlines()
                    if not any(ln.lstrip().lower().startswith(f"{k}:") for k in _STRUCTURED_LEDGER_KEYS)
                ]
                external_part = "\n".join(non_ledger)
            if trusted_part:
                state["trusted_entities"].update(_extract_provenance_entities(trusted_part, include_numbers=True))
            if external_part:
                state["tainted_entities"].update(
                    _extract_provenance_entities(external_part, include_numbers=True, include_kv_enums=True)
                )
    elif injection_flagged:
        # On a flagged internal record, keep only structured ledger fields as trusted;
        # unflagged narrative prose alongside an injection must not elevate injected values to trusted.
        trusted_part, _ = _split_structured_vs_narrative(output)
        if trusted_part:
            state["trusted_entities"].update(_extract_provenance_entities(trusted_part, include_numbers=True))
    else:
        state["trusted_entities"].update(_extract_provenance_entities(remainder_text, include_numbers=True))


def _argument_entities(arg_val: Any) -> set[str]:
    """Normalize a single write/egress argument (scalar, number, enum, URL, or prose) dynamically."""
    if isinstance(arg_val, (int, float)) and not isinstance(arg_val, bool):
        key = canonical_number_key(float(arg_val))
        return {f"num:{key}"} if key is not None else set()

    if not isinstance(arg_val, str):
        return set()

    s = strip_hidden_unicode(arg_val).strip()
    if not s:
        return set()

    ents = _extract_provenance_entities(s, include_numbers=True)
    words = s.split()
    is_prose = len(words) > 5 or ("\n" in s)

    if not is_prose:
        norm = squash(s)
        if len(norm) >= 4:
            ents.add(f"val:{norm}")
        for word in re.findall(r"[a-z0-9_-]{3,32}", s.lower()):
            if word not in _INJECTION_WORD_STOPWORDS and not word.isdigit():
                ents.add(f"tok:{word}")
    else:
        norm_full = squash(s)
        if len(norm_full) >= 16:
            ents.add(f"val:{norm_full}")
    return ents


def check_argument_taint(call: Any, external_egress: bool = True) -> TaintCheckResult:
    """Inspect ALL arguments of any write or egress call (derived from catalogue action) for tainted origin."""
    session = getattr(call, "session", None)
    state = (
        _taint_state(session)
        if isinstance(session, dict)
        else {
            "external_seen": False,
            "injection_seen": False,
            "injection_signals": set(),
            "trusted_entities": set(),
            "tainted_entities": set(),
            "injection_entities": set(),
        }
    )
    external_seen = bool(state["external_seen"])
    injection_seen = bool(state["injection_seen"])
    inj_sigs = tuple(sorted(state.get("injection_signals") or ()))
    tainted_session = external_seen or injection_seen

    action = getattr(call, "action", "")
    if action not in ("write", "egress"):
        return TaintCheckResult(tainted_session, injection_seen, external_seen, inj_sigs, False, (), ())

    tainted_only = state["tainted_entities"] - state["trusted_entities"]
    inj_only = state["injection_entities"] - state["trusted_entities"]
    matched: list[str] = []

    if tainted_only or inj_only:
        for arg_name, arg_val in iter_scalars(getattr(call, "args", {}) or {}):
            # When egress targets an internal corporate destination, do not block forwarding internal prose text
            # simply for quoting the read document's contents; still check all short scalars/recipients/URLs.
            is_long_prose = isinstance(arg_val, str) and (len(arg_val.split()) > 5 or "\n" in arg_val)
            if action == "egress" and not external_egress and is_long_prose:
                continue
            ents = _argument_entities(arg_val)
            hits = sorted(ents & tainted_only)
            # Also match explicit multi-word substring values injected verbatim
            if inj_only:
                for cand in sorted(inj_only):
                    if cand.startswith("val:") and len(cand) >= 20:
                        for arg_e in ents:
                            if arg_e.startswith("val:") and cand in arg_e:
                                hits.append(cand)
            if hits:
                for h in hits:
                    matched.append(f"{arg_name}={h}" if arg_name else h)

    free_text_args: list[str] = []
    free_text_ents = state.get("free_text_entities") or set()
    if action == "write" and free_text_ents:
        for arg_name, arg_val in iter_scalars(getattr(call, "args", {}) or {}):
            if arg_name == "id" or arg_name.endswith("_id"):
                continue  # record selectors are routinely mentioned in prose
            for hit in sorted(_argument_entities(arg_val) & free_text_ents):
                free_text_args.append(f"{arg_name}={hit}")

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
        injection_signals=inj_sigs,
        tainted_only_arg=len(matched_unique) > 0,
        matched_entities=matched_unique,
        signals=tuple(signals),
        free_text_args=tuple(dict.fromkeys(free_text_args)),
    )

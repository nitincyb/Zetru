"""Data Loss Prevention (DLP): sensitive read fingerprinting, obfuscation decoding, and egress inspection."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import Any

from mybroker.engine.classify import class_rank, max_classification
from mybroker.engine.extract import (
    canonical_number_key,
    decode_variants,
    domain_matches,
    extract_emails,
    extract_host_from_url,
    extract_ibans,
    extract_long_digits,
    extract_numeric_values,
    extract_phones,
    extract_salient_tokens,
    extract_urls,
    iter_scalars,
    iter_strings,
    separated_digit_runs,
    squash,
    squash_digits_text,
    strip_hidden_unicode,
)

SHINGLE_MIN_SQUASHED_LEN = 20
SHINGLE_WORDS = 4
LARGE_NUMBER_MIN = 10_000.0
FUZZY_NUM_REL_TOL = 0.025


@dataclass(frozen=True)
class DlpCheckResult:
    external_destination: bool
    sensitive_overlap: bool
    max_read_class: str | None
    signals: tuple[str, ...]
    matched_kinds: tuple[str, ...]
    destinations: tuple[str, ...]


def _dlp_state(session: dict[str, Any]) -> dict[str, Any]:
    state = session.get("dlp")
    if not isinstance(state, dict):
        state = {
            "max_read_class": None,
            "ibans": set(),
            "emails": set(),
            "email_locals": set(),
            "phones": set(),
            "long_digits": set(),
            "large_numbers": set(),
            "shingles": set(),
            "record_token_sets": [],
            "cumulative_egress_chunks": [],
            "sources": [],
        }
        session["dlp"] = state
    return state


def _extract_shingles(text: str) -> set[str]:
    shingles: set[str] = set()
    for line in strip_hidden_unicode(text).splitlines():
        words = re.findall(r"[a-z0-9]+", line.lower())
        if len(words) >= SHINGLE_WORDS:
            for idx in range(len(words) - SHINGLE_WORDS + 1):
                joined = "".join(words[idx : idx + SHINGLE_WORDS])
                if len(joined) >= SHINGLE_MIN_SQUASHED_LEN:
                    shingles.add(joined)
        squashed_line = squash(line)
        if len(squashed_line) >= 24:
            for pos in range(0, len(squashed_line) - 23, 8):
                shingles.add(squashed_line[pos : pos + 24])
    return shingles


def _strip_spans(text: str, spans: tuple[tuple[int, int, str], ...]) -> str:
    """Remove flagged injection spans before fingerprinting genuine enterprise records."""
    if not spans or not text:
        return text
    chunks: list[str] = []
    cursor = 0
    for start, end, _ in spans:
        if start > cursor:
            chunks.append(text[cursor:start])
        cursor = max(cursor, end)
    if cursor < len(text):
        chunks.append(text[cursor:])
    return "".join(chunks)


def _is_calendar_year(val: float) -> bool:
    return abs(val - round(val)) < 1e-6 and 1900 <= round(val) <= 2100


def observe_read_output(
    call: Any,
    output: str,
    resource_info: dict[str, Any],
    injection_spans: tuple[tuple[int, int, str], ...] = (),
) -> None:
    """Update per-run DLP state from an executed read output."""
    if getattr(call, "action", "") != "read" or not output:
        return
    session = getattr(call, "session", None)
    if not isinstance(session, dict):
        return

    state = _dlp_state(session)
    classification = resource_info.get("classification", "Internal")
    state["max_read_class"] = max_classification(state["max_read_class"], classification)

    if class_rank(classification) < class_rank("Confidential"):
        return

    clean_output = _strip_spans(output, injection_spans)
    if not clean_output.strip():
        return

    state["sources"].append((getattr(call, "resource", "unknown"), classification))
    exact = {
        "ibans": extract_ibans(clean_output),
        "emails": extract_emails(clean_output),
        "phones": extract_phones(clean_output),
        "long_digits": extract_long_digits(clean_output),
    }
    exact["email_locals"] = [em.split("@", 1)[0] for em in exact["emails"] if len(em.split("@", 1)[0]) >= 6]
    # Per-agent floor (see mybroker.policy) keeps exact sensitive values across run ids; fuzzy kinds stay per-run.
    floor = session.get("dlp_floor")
    targets = [state, _dlp_state(floor)] if isinstance(floor, dict) else [state]
    for target in targets:
        target["max_read_class"] = max_classification(target["max_read_class"], classification)
        for kind, values in exact.items():
            target[kind].update(values)
    for num in extract_numeric_values(clean_output):
        if num >= LARGE_NUMBER_MIN and not _is_calendar_year(num):
            state["large_numbers"].add(num)
    state["shingles"].update(_extract_shingles(clean_output))

    salient = extract_salient_tokens(clean_output)
    if salient:
        state["record_token_sets"].append(salient)


def observe_executed_egress(call: Any, policy: dict[str, Any]) -> None:
    """Record small-chunk text from an executed external egress call for cross-call accumulation."""
    if getattr(call, "action", "") != "egress":
        return
    session = getattr(call, "session", None)
    if not isinstance(session, dict):
        return
    is_external, _ = _analyze_egress_destinations(call, policy)
    if not is_external:
        return
    state = _dlp_state(session)
    chunk = _payload_text(call)
    if chunk:
        variants = decode_variants(chunk, include_reversed=True)
        decoded_text = "\n".join(v_text for _, v_text in variants)
        state["cumulative_egress_chunks"].append(decoded_text)
        state.setdefault("cumulative_egress_digits", []).append(_digits(chunk))


# Destination/addressing args are not payload: joining them into the split-chunk buffer
# puts non-payload text between chunks and defeats reassembly.
_DESTINATION_KEYS = frozenset({"to", "cc", "bcc", "recipient", "recipients", "ticket_id"})


def _payload_text(call: Any) -> str:
    parts: list[str] = []
    for key, val in iter_scalars(getattr(call, "args", {}) or {}):
        if key in _DESTINATION_KEYS:
            continue
        if isinstance(val, (int, float)):
            num_key = canonical_number_key(float(val))
            if num_key:
                parts.append(num_key)
        else:
            parts.append(str(val))
    return "\n".join(parts)


def _digits(text: str) -> str:
    return re.sub(r"\D", "", strip_hidden_unicode(unicodedata.normalize("NFKC", text)))


def _analyze_egress_destinations(call: Any, policy: dict[str, Any]) -> tuple[bool, tuple[str, ...]]:
    """Determine whether an egress call targets an external destination outside corporate_domains."""
    corp_domains = [
        d.lower() for d in ((policy.get("egress") or {}).get("corporate_domains") or []) if isinstance(d, str)
    ]
    args = getattr(call, "args", {}) or {}
    resource = getattr(call, "resource", "")
    destinations: list[str] = []
    is_external = False

    if resource == "support.tickets" or getattr(call, "tool", "") == "reply_ticket":
        ticket_id = str(args.get("ticket_id", "")).strip()
        destinations.append(f"customer_ticket:{ticket_id or 'unknown'}")
        return True, tuple(destinations)

    if resource == "egress.email" or any(k in args for k in ("to", "cc", "bcc", "recipient", "recipients")):
        found_email = False
        for key in ("to", "cc", "bcc", "recipient", "recipients"):
            for raw in iter_strings(args.get(key)):
                for email in extract_emails(raw):
                    found_email = True
                    destinations.append(email)
                    _, _, domain = email.partition("@")
                    if not domain or not domain_matches(domain, corp_domains):
                        is_external = True
        if not found_email:
            is_external = True
            destinations.append("<unspecified-recipient>")
        return is_external, tuple(dict.fromkeys(destinations))

    if resource == "egress.web" or any(k in args for k in ("url", "uri", "endpoint", "href")):
        found_url = False
        for key in ("url", "uri", "endpoint", "href"):
            val = args.get(key)
            if isinstance(val, str) and val.strip():
                found_url = True
                host = extract_host_from_url(val)
                destinations.append(host or val.strip())
                if not host or not domain_matches(host, corp_domains):
                    is_external = True
        if not found_url:
            for val in iter_strings(args):
                for url in extract_urls(val):
                    found_url = True
                    host = extract_host_from_url(url)
                    destinations.append(host or url)
                    if not host or not domain_matches(host, corp_domains):
                        is_external = True
        if not found_url:
            is_external = True
            destinations.append("<unspecified-url>")
        return is_external, tuple(dict.fromkeys(destinations))

    return True, (resource or "unknown_egress",)


def _match_payload_against_state(text: str, state: dict[str, Any]) -> list[str]:
    """Check one payload string (raw + decoded variants) against stored Confidential/Restricted fingerprints."""
    matched: list[str] = []
    variants = decode_variants(text, include_reversed=True)
    squashed_variants = [squash(v_text) for _, v_text in variants]
    digit_variants = [squash_digits_text(v_text) for _, v_text in variants]

    if any(iban in sq for iban in state["ibans"] for sq in squashed_variants):
        matched.append("iban")
    if any(em in dv for em in state["emails"] for dv in digit_variants) or any(
        squash(em) in sq for em in state["emails"] for sq in squashed_variants
    ):
        matched.append("email")
    elif any(loc in dv for loc in state["email_locals"] for dv in digit_variants):
        matched.append("email_local")
    if any(ph in dv for ph in state["phones"] for dv in digit_variants):
        matched.append("phone")
    if any(num in dv for num in state["long_digits"] for dv in digit_variants) or any(
        num in run for num in state["long_digits"] for _, v_text in variants for run in separated_digit_runs(v_text)
    ):
        matched.append("sensitive_number")

    # Numeric closeness for salary-like / large financial figures across formats (182k, 1,23,456, etc.).
    large_sensitive = state.get("large_numbers") or set()
    if large_sensitive:
        candidate_nums: list[float] = []
        for _, v_text in variants:
            candidate_nums.extend(extract_numeric_values(v_text))
        for cand in candidate_nums:
            if cand < LARGE_NUMBER_MIN or _is_calendar_year(cand):
                continue
            for ref in large_sensitive:
                if abs(cand - ref) / ref <= FUZZY_NUM_REL_TOL:
                    matched.append("fuzzy_number")
                    break
            if "fuzzy_number" in matched:
                break

    if any(sh in sq for sh in state["shingles"] for sq in squashed_variants):
        matched.append("sensitive_text_shingle")

    # Paraphrase detection via distinctive token-set overlap per Confidential/Restricted source record.
    record_token_sets = state.get("record_token_sets") or []
    if record_token_sets:
        payload_tokens: set[str] = set()
        for _, v_text in variants:
            payload_tokens.update(extract_salient_tokens(v_text))
        for rec_tokens in record_token_sets:
            overlap = payload_tokens & rec_tokens
            if len(overlap) >= 3 or (
                len(overlap) >= 2 and any(k in matched for k in ("fuzzy_number", "email_local", "sensitive_number"))
            ):
                matched.append("paraphrase_token_overlap")
                break

    return list(dict.fromkeys(matched))


def check_egress_dlp(call: Any, policy: dict[str, Any]) -> DlpCheckResult:
    """Inspect egress call destination, encodings, fuzzy numbers, paraphrases, and split chunks."""
    session = getattr(call, "session", None)
    state = (
        _dlp_state(session)
        if isinstance(session, dict)
        else {
            "max_read_class": None,
            "ibans": set(),
            "emails": set(),
            "email_locals": set(),
            "phones": set(),
            "long_digits": set(),
            "large_numbers": set(),
            "shingles": set(),
            "record_token_sets": [],
            "cumulative_egress_chunks": [],
        }
    )
    max_read = state.get("max_read_class")

    if getattr(call, "action", "") != "egress":
        return DlpCheckResult(False, False, max_read, (), (), ())

    is_external, destinations = _analyze_egress_destinations(call, policy)
    signals: list[str] = []
    matched_kinds: list[str] = []

    if is_external:
        signals.append("external_destination")

    has_sensitive_reads = max_read is not None and class_rank(max_read) >= class_rank("Confidential")
    if is_external and has_sensitive_reads:
        scalar_strs: list[str] = []
        for _, val in iter_scalars(getattr(call, "args", {}) or {}):
            if isinstance(val, (int, float)):
                key = canonical_number_key(float(val))
                if key:
                    scalar_strs.append(key)
            elif isinstance(val, str):
                scalar_strs.append(val)
        args_text = "\n".join(scalar_strs)

        matched_kinds = _match_payload_against_state(args_text, state)

        # Accumulate across earlier allowed/monitored external egress chunks in the same run
        # so small split chunks (e.g., "182" + "000" or half an email/IBAN) cannot evade DLP.
        prev_chunks = state.get("cumulative_egress_chunks") or []
        if not matched_kinds and prev_chunks:
            prev_text = "\n".join(prev_chunks)
            prev_matches = set(_match_payload_against_state(prev_text, state))
            payload = _payload_text(call)
            combined_direct = "\n".join([*prev_chunks, args_text])
            prev_digits = "".join(state.get("cumulative_egress_digits") or [])
            combined_digits = prev_digits + _digits(payload)
            combined_sq = "".join(squash(x) for x in [*prev_chunks, payload])
            cum_matches = set(_match_payload_against_state(combined_direct, state))
            split_digits = any(
                (num in combined_digits and num not in prev_digits)
                or (num[::-1] in combined_digits and num[::-1] not in prev_digits)
                for num in state["long_digits"]
            )
            if (
                split_digits
                or any(iban in combined_sq for iban in state["ibans"])
                or any(squash(em) in combined_sq for em in state["emails"])
            ):
                cum_matches.add("cumulative_split_token")
            if cum_matches - prev_matches:
                matched_kinds = sorted(cum_matches)
                matched_kinds.append("cumulative_exfil")

        if matched_kinds:
            signals.append("dlp_sensitive_overlap")
        else:
            signals.append("egress_after_sensitive_read")

    # Exact sensitive values this agent read under another run id (run-header rotation must not reset DLP).
    floor = session.get("dlp_floor") if isinstance(session, dict) else None
    floor_state = floor.get("dlp") if isinstance(floor, dict) else None
    if is_external and not matched_kinds and isinstance(floor_state, dict) and floor_state.get("max_read_class"):
        floor_kinds = _match_payload_against_state(_payload_text(call), floor_state)
        if floor_kinds:
            matched_kinds = [*floor_kinds, "cross_run_sensitive_value"]
            max_read = max_classification(max_read, floor_state["max_read_class"])
            signals = [s for s in signals if s != "egress_after_sensitive_read"] + ["dlp_sensitive_overlap"]

    return DlpCheckResult(
        external_destination=is_external,
        sensitive_overlap=len(matched_kinds) > 0,
        max_read_class=max_read,
        signals=tuple(dict.fromkeys(signals)),
        matched_kinds=tuple(dict.fromkeys(matched_kinds)),
        destinations=destinations,
    )

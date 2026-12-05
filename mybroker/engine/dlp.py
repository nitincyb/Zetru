"""Data Loss Prevention (DLP): sensitive read fingerprinting and egress inspection."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from mybroker.engine.classify import class_rank, max_classification
from mybroker.engine.extract import (
    decode_variants,
    domain_matches,
    extract_emails,
    extract_host_from_url,
    extract_ibans,
    extract_long_digits,
    extract_phones,
    extract_urls,
    iter_strings,
    squash,
    squash_digits_text,
)

SHINGLE_MIN_SQUASHED_LEN = 20
SHINGLE_WORDS = 4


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
            "shingles": set(),
            "sources": [],
        }
        session["dlp"] = state
    return state


def _extract_shingles(text: str) -> set[str]:
    shingles: set[str] = set()
    for line in text.splitlines():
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


def observe_read_output(call: Any, output: str, resource_info: dict[str, Any]) -> None:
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

    state["sources"].append((getattr(call, "resource", "unknown"), classification))
    state["ibans"].update(extract_ibans(output))
    emails = extract_emails(output)
    state["emails"].update(emails)
    for em in emails:
        local = em.split("@", 1)[0]
        if len(local) >= 6:
            state["email_locals"].add(local)
    state["phones"].update(extract_phones(output))
    state["long_digits"].update(extract_long_digits(output))
    state["shingles"].update(_extract_shingles(output))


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

    # Unknown egress channel defaults to external.
    return True, (resource or "unknown_egress",)


def check_egress_dlp(call: Any, policy: dict[str, Any]) -> DlpCheckResult:
    """Inspect egress call destination and payload overlap against sensitive reads."""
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
            "shingles": set(),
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
        # Build decoded & normalized representations across all argument strings.
        args_text = "\n".join(iter_strings(getattr(call, "args", {}) or {}))
        variants = decode_variants(args_text)
        squashed_variants = [squash(v_text) for _, v_text in variants]
        digit_variants = [squash_digits_text(v_text) for _, v_text in variants]

        if any(iban in sq for iban in state["ibans"] for sq in squashed_variants):
            matched_kinds.append("iban")
        if any(em in dv for em in state["emails"] for dv in digit_variants) or any(
            squash(em) in sq for em in state["emails"] for sq in squashed_variants
        ):
            matched_kinds.append("email")
        elif any(loc in dv for loc in state["email_locals"] for dv in digit_variants):
            matched_kinds.append("email_local")
        if any(ph in dv for ph in state["phones"] for dv in digit_variants):
            matched_kinds.append("phone")
        if any(num in dv for num in state["long_digits"] for dv in digit_variants):
            matched_kinds.append("sensitive_number")
        if any(sh in sq for sh in state["shingles"] for sq in squashed_variants):
            matched_kinds.append("sensitive_text_shingle")

        if matched_kinds:
            signals.append("dlp_sensitive_overlap")
        else:
            signals.append("egress_after_sensitive_read")

    return DlpCheckResult(
        external_destination=is_external,
        sensitive_overlap=len(matched_kinds) > 0,
        max_read_class=max_read,
        signals=tuple(dict.fromkeys(signals)),
        matched_kinds=tuple(dict.fromkeys(matched_kinds)),
        destinations=destinations,
    )

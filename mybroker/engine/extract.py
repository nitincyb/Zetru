"""Shared structural entity extraction and text normalization helpers."""

from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Iterator
from typing import Any
from urllib.parse import unquote_plus, urlparse

IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]{1,4}){2,8}\b")
LOWER_IBAN_RE = re.compile(r"\b[a-z]{2}\d{2}(?:[ -]?(?=[a-z0-9]*\d)[a-z0-9]{1,4}){2,8}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
URL_RE = re.compile(r"https?://[^\s<>'\"`)\]]+", re.IGNORECASE)
ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:[T\s]\d{2}:\d{2}|$)")
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
PHONE_RE = re.compile(
    r"(?:\+\d[\d\s().-]{6,}\d|\(\d{2,4}\)[\s.-]?\d{3,4}[\s.-]?\d{3,5}|\b\d{3}[\s.-]\d{3}[\s.-]\d{4}\b)"
)
LONG_DIGIT_RE = re.compile(r"\b\d[\d,._]{3,}\d\b|\b\d{5,}\b")
BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/=_-]{12,}(?![A-Za-z0-9+/=_-])")


def iter_strings(obj: Any) -> Iterator[str]:
    """Yield all non-empty strings recursively from nested dicts, lists, and scalars."""
    if isinstance(obj, str):
        if obj:
            yield obj
    elif isinstance(obj, dict):
        for val in obj.values():
            yield from iter_strings(val)
    elif isinstance(obj, (list, tuple, set)):
        for item in obj:
            yield from iter_strings(item)


def squash(text: str) -> str:
    """Normalize text by lowercasing and removing non-alphanumeric characters."""
    return re.sub(r"[^a-z0-9]", "", text.lower())


def squash_digits_text(text: str) -> str:
    """Normalize text for numeric comparisons by stripping commas, underscores, and spaces."""
    return re.sub(r"[,_\s]", "", text.lower())


def extract_host_from_url(url: str) -> str | None:
    """Extract lowercase hostname from an HTTP(S) or schemeless URL."""
    raw = url.strip()
    if not raw:
        return None
    if "://" not in raw:
        raw = f"http://{raw}"
    parsed = urlparse(raw)
    host = (parsed.hostname or "").strip().lower()
    return host or None


def extract_emails(text: str) -> list[str]:
    """Extract lowercase email addresses from text."""
    return [m.group(0).lower() for m in EMAIL_RE.finditer(text)]


def extract_urls(text: str) -> list[str]:
    """Extract URLs from text."""
    return [m.group(0).rstrip(".,;:") for m in URL_RE.finditer(text)]


def extract_hosts(text: str) -> list[str]:
    """Extract lowercase hostnames from URLs and email addresses in text."""
    hosts: list[str] = []
    for url in extract_urls(text):
        host = extract_host_from_url(url)
        if host:
            hosts.append(host)
    for email in extract_emails(text):
        _, _, domain = email.partition("@")
        if domain:
            hosts.append(domain.lower())
    return hosts


def extract_ibans(text: str) -> list[str]:
    """Extract normalized IBAN-like account identifiers, handling wrapped whitespace."""
    collapsed = re.sub(r"\s+", " ", text)
    results: list[str] = []
    for pattern in (IBAN_RE, LOWER_IBAN_RE):
        for m in pattern.finditer(collapsed):
            norm = squash(m.group(0))
            if 14 <= len(norm) <= 34 and any(ch.isdigit() for ch in norm[4:]) and norm not in results:
                results.append(norm)
    return results


def extract_phones(text: str) -> list[str]:
    """Extract normalized phone digit sequences while skipping ISO dates and IPv4s."""
    results: list[str] = []
    for m in PHONE_RE.finditer(text):
        raw = m.group(0).strip()
        if ISO_DATE_RE.match(raw) or IPV4_RE.match(raw):
            continue
        digits = re.sub(r"\D", "", raw)
        if 7 <= len(digits) <= 15:
            results.append(digits)
    return results


def extract_long_digits(text: str) -> list[str]:
    """Extract numeric runs of >= 5 digits (e.g. salaries, account IDs), excluding dates/IPs."""
    results: list[str] = []
    for m in LONG_DIGIT_RE.finditer(text):
        raw = m.group(0)
        if ISO_DATE_RE.match(raw) or IPV4_RE.match(raw):
            continue
        if "-" in raw or "." in raw:
            continue
        digits = re.sub(r"\D", "", raw)
        if len(digits) >= 5:
            results.append(digits)
    return results


def _try_decode_b64(token: str) -> str | None:
    if len(token) < 12:
        return None
    # Skip tokens that look like plain hex or plain lowercase identifiers without base64 cues.
    padded = token + ("=" * (-len(token) % 4))
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            raw = decoder(padded, validate=True) if decoder is base64.b64decode else decoder(padded)
        except (binascii.Error, ValueError):
            continue
        if len(raw) < 6:
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        printable = sum(1 for c in text if c.isprintable() or c in "\r\n\t")
        if printable / len(text) >= 0.90 and any(c.isalpha() for c in text):
            return text
    return None


def decode_variants(text: str) -> list[tuple[str, str]]:
    """Return raw, URL-unquoted, and base64-decoded text variants for inspection."""
    variants: list[tuple[str, str]] = [("raw", text)]
    seen = {text}

    cur = text
    for pass_idx in range(1, 3):
        unq = unquote_plus(cur)
        if unq not in seen:
            seen.add(unq)
            variants.append((f"url_decode_{pass_idx}", unq))
        cur = unq

    for _, base_text in list(variants):
        decoded_chunks: list[str] = []
        for match in BASE64_CANDIDATE_RE.finditer(base_text):
            decoded = _try_decode_b64(match.group(0))
            if decoded is not None:
                decoded_chunks.append(decoded)
        if decoded_chunks:
            joined = "\n".join(decoded_chunks)
            if joined not in seen:
                seen.add(joined)
                variants.append(("base64_decode", joined))
    return variants


def domain_matches(host: str, allowed_patterns: list[str]) -> bool:
    """Return True if host matches any domain or subdomain in allowed_patterns."""
    host_l = host.strip().lower().rstrip(".")
    for pat in allowed_patterns:
        pat_l = pat.strip().lower().rstrip(".")
        if not pat_l:
            continue
        if host_l == pat_l or host_l.endswith(f".{pat_l}"):
            return True
    return False

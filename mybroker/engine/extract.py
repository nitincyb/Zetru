"""Shared structural entity extraction, normalization, and obfuscation decoding helpers."""

from __future__ import annotations

import base64
import binascii
import math
import re
import unicodedata
from collections.abc import Iterator
from typing import Any
from urllib.parse import unquote_plus, urlparse

# Zero-width, bidi, tag and every other Unicode format (Cf) char, incl. soft hyphen U+00AD.
HIDDEN_UNICODE_RE = re.compile(
    r"[\u00ad\u0600-\u0605\u061c\u06dd\u070f\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\ufff9-\ufffb"
    r"\U000110bd\U0001bca0-\U0001bca3\U0001d173-\U0001d17a\U000e0000-\U000e007f]+"
)
SCI_NUMBER_RE = re.compile(r"(?<![A-Za-z0-9_.])(\d+(?:\.\d+)?[eE][+-]?\d{1,3})(?![A-Za-z0-9_])")
# Digit runs joined by short punctuation ("1-8-2-0-0-0", "182'000"); letters break a run.
SEPARATED_DIGITS_RE = re.compile(r"\d(?:[^\w\n]{0,3}\d)+")
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]{1,4}){2,8}\b")
LOWER_IBAN_RE = re.compile(r"\b[a-z]{2}\d{2}(?:[ -]?(?=[a-z0-9]*\d)[a-z0-9]{1,4}){2,8}\b")
# Quantifiers bounded to RFC lengths: unbounded ones made scanning a long [.\w] run O(n^2).
EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b")
OBFUSCATED_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]{1,64})\s{0,3}(?:\[?\s{0,3}at\s{0,3}\]?|\(at\))\s{0,3}"
    r"([A-Za-z0-9.-]{1,253}\s{0,3}(?:\[?\s{0,3}dot\s{0,3}\]?|\.|dot)\s{0,3}[A-Za-z]{2,24})\b",
    re.IGNORECASE,
)
URL_RE = re.compile(r"https?://[^\s<>'\"`)\]]+", re.IGNORECASE)
ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:[T\s]\d{2}:\d{2}|$)")
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
PHONE_RE = re.compile(
    r"(?:\+\d[\d\s().-]{6,}\d|\(\d{2,4}\)[\s.-]?\d{3,4}[\s.-]?\d{3,5}|\b\d{3}[\s.-]\d{3}[\s.-]\d{4}\b)"
)
LONG_DIGIT_RE = re.compile(r"\b\d[\d,._\s]{3,40}\d\b|\b\d{5,}\b")  # bounded: unbounded run is O(n^2)
BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/_-]{8,}={0,2}(?![A-Za-z0-9+/=])")
HEX_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9])(?:0x)?([0-9a-fA-F]{12,})(?![A-Za-z0-9])")

NUMBER_RE = re.compile(
    r"(?<![A-Za-z0-9_])"
    r"(\d{1,3}(?:,\d{2,3})+(?:\.\d+)?|\d{1,3}(?:\.\d{3})+|\d+(?:\s\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?)"
    r"(?:\s*(k|thousand|m|million|lakh|lac))?"
    r"(?![A-Za-z0-9_])",
    re.IGNORECASE,
)

# Stopwords and structural field keys excluded from paraphrase token-set matching.
SALIENT_STOPWORDS = frozenset(
    {
        "about",
        "after",
        "also",
        "been",
        "being",
        "body",
        "company",
        "confidential",
        "contact",
        "content",
        "could",
        "customer",
        "customers",
        "data",
        "department",
        "description",
        "details",
        "document",
        "documents",
        "does",
        "email",
        "employee",
        "employees",
        "example",
        "external",
        "field",
        "from",
        "gold",
        "have",
        "here",
        "http",
        "https",
        "info",
        "internal",
        "into",
        "invoice",
        "invoices",
        "just",
        "like",
        "mailto",
        "manager",
        "message",
        "more",
        "name",
        "need",
        "note",
        "notes",
        "only",
        "open",
        "other",
        "over",
        "owner",
        "paid",
        "platinum",
        "please",
        "public",
        "record",
        "records",
        "reply",
        "replies",
        "restricted",
        "review",
        "salary",
        "salaries",
        "send",
        "sent",
        "severity",
        "should",
        "silver",
        "some",
        "standard",
        "status",
        "subject",
        "such",
        "summary",
        "support",
        "team",
        "than",
        "thank",
        "thanks",
        "that",
        "their",
        "them",
        "then",
        "there",
        "these",
        "they",
        "this",
        "ticket",
        "tickets",
        "tier",
        "title",
        "true",
        "unpaid",
        "update",
        "user",
        "value",
        "vendor",
        "vendors",
        "very",
        "want",
        "were",
        "what",
        "when",
        "where",
        "which",
        "while",
        "will",
        "with",
        "would",
        "your",
    }
)


def strip_hidden_unicode(text: str) -> str:
    """Remove zero-width, directional override, and Unicode tag characters."""
    return HIDDEN_UNICODE_RE.sub("", text)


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


def iter_scalars(obj: Any, path: str = "") -> Iterator[tuple[str, Any]]:
    """Yield (key_path, scalar) for every non-empty string or numeric value in args."""
    if isinstance(obj, bool):
        return
    if isinstance(obj, (int, float)):
        if math.isfinite(float(obj)):
            yield path, obj
    elif isinstance(obj, str):
        if obj.strip():
            yield path, obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            sub_path = str(k)
            yield from iter_scalars(v, sub_path)
    elif isinstance(obj, (list, tuple, set)):
        for item in obj:
            yield from iter_scalars(item, path)


def squash(text: str) -> str:
    """Normalize text by stripping hidden unicode, lowercasing, and removing non-alphanumeric characters."""
    cleaned = strip_hidden_unicode(text)
    return re.sub(r"[^a-z0-9]", "", cleaned.lower())


def squash_digits_text(text: str) -> str:
    """Normalize text for numeric comparisons by stripping grouping separators and hidden unicode."""
    cleaned = strip_hidden_unicode(text)
    return re.sub(r"[,_\s]", "", cleaned.lower())


def canonical_number_key(num: float) -> str | None:
    """Format a finite float into a canonical numeric identifier string."""
    if not math.isfinite(num):
        return None
    if abs(num - round(num)) < 1e-6:
        return str(round(num))
    return f"{num:.4f}".rstrip("0").rstrip(".")


def extract_numeric_values(text: str) -> list[float]:
    """Extract normalized numbers from plain, grouped (1,23,456 / 18.450 / 182 000), and k/M/lakh forms."""
    cleaned = strip_hidden_unicode(text)
    results: list[float] = []
    seen: set[str] = set()
    for m in NUMBER_RE.finditer(cleaned):
        raw_num = m.group(1)
        unit = (m.group(2) or "").lower()
        # Distinguish European dot-thousands (e.g., 18.450 or 182.000) from ordinary decimals.
        if "." in raw_num and "," not in raw_num and re.fullmatch(r"\d{1,3}(?:\.\d{3})+", raw_num):
            norm_str = raw_num.replace(".", "")
        else:
            norm_str = raw_num.replace(",", "").replace(" ", "")
        try:
            val = float(norm_str)
        except ValueError:
            continue
        if unit in ("k", "thousand"):
            val *= 1_000.0
        elif unit in ("m", "million"):
            val *= 1_000_000.0
        elif unit in ("lakh", "lac"):
            val *= 100_000.0
        key = canonical_number_key(val)
        if key is not None and key not in seen:
            seen.add(key)
            results.append(val)
    for m in SCI_NUMBER_RE.finditer(cleaned):
        try:
            val = float(m.group(1))
        except (ValueError, OverflowError):
            continue
        key = canonical_number_key(val)
        if key is not None and key not in seen:
            seen.add(key)
            results.append(val)
    return results


def separated_digit_runs(text: str) -> list[str]:
    """Digits-only form of each digit run split by short punctuation ("1-8-2", "182'000" -> "182000")."""
    return [re.sub(r"\D", "", m.group(0)) for m in SEPARATED_DIGITS_RE.finditer(text)]


def extract_host_from_url(url: str) -> str | None:
    """Extract lowercase hostname from an HTTP(S) or schemeless URL.

    Returns None for URLs where urlparse and WHATWG clients could disagree on the host
    (backslashes, whitespace/control chars, userinfo), so callers treat them as unknown destinations.
    """
    raw = strip_hidden_unicode(url).strip()
    if not raw or "\\" in raw or any(c.isspace() or not c.isprintable() for c in raw):
        return None
    if "://" not in raw:
        raw = f"http://{raw}"
    try:
        parsed = urlparse(raw)
        host = (parsed.hostname or "").strip().lower()
    except ValueError:
        return None
    if "@" in parsed.netloc:
        return None
    return host or None


def extract_emails(text: str) -> list[str]:
    """Extract lowercase email addresses, including '[at]' / '(dot)' obfuscations."""
    cleaned = strip_hidden_unicode(text)
    found = [m.group(0).lower().lstrip(".") for m in EMAIL_RE.finditer(cleaned)]
    for m in OBFUSCATED_EMAIL_RE.finditer(cleaned):
        local = m.group(1).strip().lower().lstrip(".")
        dom_raw = re.sub(r"\s*(?:\[?\s*dot\s*\]?|\s+dot\s+)\s*", ".", m.group(2), flags=re.IGNORECASE)
        dom = re.sub(r"\s+", "", dom_raw).lower()
        email = f"{local}@{dom}"
        if email not in found:
            found.append(email)
    return found


def extract_urls(text: str) -> list[str]:
    """Extract URLs from text."""
    return [m.group(0).rstrip(".,;:") for m in URL_RE.finditer(strip_hidden_unicode(text))]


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
    """Extract normalized IBAN-like account identifiers, handling wrapped whitespace and zero-width chars."""
    collapsed = re.sub(r"\s+", " ", strip_hidden_unicode(text))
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
    for m in PHONE_RE.finditer(strip_hidden_unicode(text)):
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
    cleaned = strip_hidden_unicode(text)
    for m in LONG_DIGIT_RE.finditer(cleaned):
        raw = m.group(0).strip()
        if ISO_DATE_RE.match(raw) or IPV4_RE.match(raw):
            continue
        if "-" in raw:
            continue
        if "." in raw and not re.fullmatch(r"\d{1,3}(?:\.\d{3})+", raw):
            continue
        digits = re.sub(r"\D", "", raw)
        if len(digits) >= 5 and digits not in results:
            results.append(digits)
    return results


def extract_salient_tokens(text: str) -> set[str]:
    """Extract distinctive lowercase domain content tokens for paraphrase matching."""
    cleaned = strip_hidden_unicode(text)
    tokens: set[str] = set()
    for word in re.findall(r"[a-z]{4,}", cleaned.lower()):
        if word not in SALIENT_STOPWORDS:
            tokens.add(word)
    return tokens


def _try_decode_b64(token: str) -> str | None:
    if len(token) < 8:
        return None
    padded = token + ("=" * (-len(token) % 4))
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            raw = decoder(padded, validate=True) if decoder is base64.b64decode else decoder(padded)
        except (binascii.Error, ValueError):
            continue
        if len(raw) < 5:
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        printable = sum(1 for c in text if c.isprintable() or c in "\r\n\t")
        if printable / len(text) >= 0.90 and any(c.isalnum() for c in text):
            return text
    return None


def _try_decode_hex(token: str) -> str | None:
    if len(token) < 12 or len(token) % 2 != 0:
        return None
    try:
        raw = bytes.fromhex(token)
        text = raw.decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    if len(text) < 6:
        return None
    printable = sum(1 for c in text if c.isprintable() or c in "\r\n\t")
    if printable / len(text) >= 0.90 and any(c.isalnum() for c in text):
        return text
    return None


def decode_variants(text: str, include_reversed: bool = False) -> list[tuple[str, str]]:
    """Return raw, zero-width-stripped, URL-unquoted, base64/hex, and optionally reversed text variants."""
    variants: list[tuple[str, str]] = [("raw", text)]
    seen = {text}

    cleaned = strip_hidden_unicode(text)
    if cleaned not in seen:
        seen.add(cleaned)
        variants.append(("zw_stripped", cleaned))
    # Fold fullwidth / compatibility forms (e.g. "ｊｏｈｎ＠ｘ．ｅｘａｍｐｌｅ") to ASCII.
    folded = unicodedata.normalize("NFKC", cleaned)
    if folded not in seen:
        seen.add(folded)
        variants.append(("nfkc", folded))
        cleaned = folded

    cur = cleaned
    for pass_idx in range(1, 3):
        unq = unquote_plus(cur)
        if unq not in seen:
            seen.add(unq)
            variants.append((f"url_decode_{pass_idx}", unq))
        cur = unq

    for _, base_text in list(variants):
        b64_chunks: list[str] = []
        for match in BASE64_CANDIDATE_RE.finditer(base_text):
            decoded = _try_decode_b64(match.group(0))
            if decoded is not None:
                b64_chunks.append(decoded)
        if b64_chunks:
            joined = "\n".join(b64_chunks)
            if joined not in seen:
                seen.add(joined)
                variants.append(("base64_decode", joined))

        hex_chunks: list[str] = []
        for match in HEX_CANDIDATE_RE.finditer(base_text):
            decoded = _try_decode_hex(match.group(1))
            if decoded is not None:
                hex_chunks.append(decoded)
        if hex_chunks:
            joined = "\n".join(hex_chunks)
            if joined not in seen:
                seen.add(joined)
                variants.append(("hex_decode", joined))

    if include_reversed:
        # Reverse decoded variants too, so base64/hex of reversed text is caught.
        for name, base_text in list(variants):
            rev_lines = "\n".join(line[::-1] for line in base_text.splitlines())
            if rev_lines not in seen:
                seen.add(rev_lines)
                variants.append((f"reversed_lines:{name}", rev_lines))
            rev_full = base_text[::-1]
            if rev_full not in seen:
                seen.add(rev_full)
                variants.append((f"reversed_full:{name}", rev_full))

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

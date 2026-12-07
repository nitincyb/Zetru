"""CLI for verifying, exporting (ECS NDJSON), and viewing mybroker audit logs."""

from __future__ import annotations

import argparse
import base64
import json
import os
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from mybroker.audit import (
    GENESIS_PREV_HASH,
    compute_record_hash,
    decode_public_key,
    encode_public_key,
    head_path_for,
    head_signing_payload,
    key_fingerprint,
)


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    records: int
    bad_seq: int | None = None
    reason: str = ""
    detail: str = ""


def _verify_ed25519(public_key, sig_b64: Any, payload: bytes) -> bool:
    if not isinstance(sig_b64, str) or not sig_b64:
        return False
    try:
        sig_bytes = base64.b64decode(sig_b64.encode("ascii"), validate=True)
        public_key.verify(sig_bytes, payload)
        return True
    except (InvalidSignature, ValueError):
        return False


def load_pinned_pubkey(value: str | None) -> str | None:
    """Resolve a pin (--pubkey value, else $SENTINEL_AUDIT_PUBKEY): a .pub/PEM file path or a base64 key."""
    value = (value or os.environ.get("SENTINEL_AUDIT_PUBKEY", "")).strip()
    if not value:
        return None
    path = Path(value)
    text = path.read_text(encoding="utf-8").strip() if path.is_file() else value
    if "BEGIN PUBLIC KEY" in text:
        key = serialization.load_pem_public_key(text.encode("ascii"))
        if not isinstance(key, Ed25519PublicKey):
            raise ValueError("pinned key is not Ed25519")
        return encode_public_key(key)
    decode_public_key(text)  # validates
    return text


def read_lines(log_path: Path) -> list[str]:
    """Non-empty JSONL lines. Splits on \\n only: str.splitlines() also breaks on U+2028/U+0085 inside values."""
    return [line for line in log_path.read_text(encoding="utf-8").split("\n") if line.strip()]


def verify_log(log_path: Path, expected_pubkey: str | None = None) -> VerifyResult:
    """Verify the chain; a head/tail mismatch is re-checked once (a writer may be mid-append)."""
    result = _verify_once(log_path, expected_pubkey)
    if not result.ok and "head" in result.detail:
        time.sleep(0.2)
        result = _verify_once(log_path, expected_pubkey)
    return result


def _verify_once(log_path: Path, expected_pubkey: str | None) -> VerifyResult:
    """Verify hash chain, Ed25519 signatures, sequence order, anchored head file and (optionally) pinned key."""
    if not log_path.exists():
        return VerifyResult(False, 0, 0, "truncated", f"audit log not found: {log_path}")

    try:
        raw_lines = read_lines(log_path)
    except (OSError, UnicodeDecodeError) as exc:
        return VerifyResult(False, 0, 0, "modified", f"cannot read audit log: {exc}")

    if not raw_lines:
        return VerifyResult(False, 0, 0, "truncated", "audit log is empty")

    records: list[dict[str, Any]] = []
    for idx, line in enumerate(raw_lines):
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            return VerifyResult(False, idx, idx, "modified", f"invalid JSON at line {idx + 1}: {exc}")
        if not isinstance(obj, dict):
            return VerifyResult(False, idx, idx, "modified", f"non-object record at line {idx + 1}")
        records.append(obj)

    genesis = records[0]
    if genesis.get("seq") != 0:
        g_seq = genesis.get("seq")
        reason = "deleted" if isinstance(g_seq, int) and g_seq > 0 else "reordered"
        return VerifyResult(False, len(records), 0, reason, f"expected genesis seq=0, got {g_seq!r}")

    if genesis.get("prev_hash") != GENESIS_PREV_HASH:
        return VerifyResult(False, len(records), 0, "modified", "genesis prev_hash mismatch")

    pub_b64 = genesis.get("public_key")
    if not isinstance(pub_b64, str) or not pub_b64:
        return VerifyResult(False, len(records), 0, "modified", "missing Ed25519 public_key in genesis record")
    try:
        public_key = decode_public_key(pub_b64)
    except ValueError as exc:
        return VerifyResult(False, len(records), 0, "modified", f"invalid Ed25519 public_key in genesis: {exc}")
    if expected_pubkey is not None and pub_b64 != expected_pubkey:
        return VerifyResult(
            False,
            len(records),
            0,
            "key mismatch",
            f"genesis key {key_fingerprint(pub_b64)} is not the pinned key {key_fingerprint(expected_pubkey)}",
        )

    expected_genesis_hash = compute_record_hash(genesis, GENESIS_PREV_HASH)
    if genesis.get("hash") != expected_genesis_hash:
        return VerifyResult(False, len(records), 0, "modified", "genesis hash mismatch")
    if not _verify_ed25519(public_key, genesis.get("sig"), expected_genesis_hash.encode("ascii")):
        return VerifyResult(False, len(records), 0, "bad signature", "genesis Ed25519 signature invalid")

    prev_hash = expected_genesis_hash
    last_seq = 0
    for idx in range(1, len(records)):
        rec = records[idx]
        rec_seq = rec.get("seq")
        next_rec = records[idx + 1] if idx + 1 < len(records) else None

        if not isinstance(rec_seq, int) or isinstance(rec_seq, bool):
            return VerifyResult(False, len(records), idx, "modified", f"non-integer seq {rec_seq!r}")

        if rec_seq != idx:
            if next_rec is not None and next_rec.get("seq") == idx and rec_seq == idx + 1:
                return VerifyResult(
                    False, len(records), idx, "reordered", f"record seq={rec_seq} appears before seq={idx}"
                )
            if rec_seq < idx or (next_rec is not None and next_rec.get("seq") == idx):
                return VerifyResult(
                    False, len(records), rec_seq, "inserted", f"unexpected/duplicate seq={rec_seq} at position {idx}"
                )
            if rec_seq > idx:
                return VerifyResult(False, len(records), idx, "deleted", f"missing seq={idx} (found seq={rec_seq})")
            return VerifyResult(False, len(records), idx, "reordered", f"expected seq={idx}, got seq={rec_seq}")

        if rec.get("prev_hash") != prev_hash:
            return VerifyResult(False, len(records), idx, "modified", f"prev_hash mismatch at seq={idx}")

        expected_hash = compute_record_hash(rec, prev_hash)
        if rec.get("hash") != expected_hash:
            return VerifyResult(False, len(records), idx, "modified", f"hash mismatch at seq={idx}")

        if not _verify_ed25519(public_key, rec.get("sig"), expected_hash.encode("ascii")):
            return VerifyResult(False, len(records), idx, "bad signature", f"Ed25519 signature invalid at seq={idx}")

        prev_hash = expected_hash
        last_seq = idx

    head_path = head_path_for(log_path)
    if not head_path.exists():
        return VerifyResult(
            False,
            len(records),
            last_seq,
            "truncated",
            f"missing signed head anchor ({head_path.name}); cannot verify against truncation",
        )
    try:
        head = json.loads(head_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        return VerifyResult(False, len(records), last_seq, "modified", f"invalid head file {head_path.name}: {exc}")

    if not isinstance(head, dict) or not isinstance(head.get("seq"), int) or not isinstance(head.get("hash"), str):
        return VerifyResult(False, len(records), last_seq, "modified", f"malformed head file {head_path.name}")

    head_seq = head["seq"]
    head_hash = head["hash"]
    if not _verify_ed25519(public_key, head.get("sig"), head_signing_payload(head_seq, head_hash)):
        return VerifyResult(False, len(records), head_seq, "bad signature", "signed head anchor signature invalid")

    if head_seq > last_seq:
        return VerifyResult(
            False,
            len(records),
            last_seq + 1,
            "truncated",
            f"log ends at seq={last_seq}, but signed head anchors seq={head_seq}",
        )
    if head_seq != last_seq or head_hash != prev_hash:
        return VerifyResult(
            False,
            len(records),
            last_seq,
            "modified",
            f"signed head (seq={head_seq}) does not match log tail (seq={last_seq})",
        )

    return VerifyResult(True, len(records))


_ECS_TYPE_BY_ACTION = {"read": "access", "write": "change", "egress": "connection"}


def to_ecs_record(record: dict[str, Any]) -> dict[str, Any]:
    """Convert an audit record to an ECS event; the raw broker record is kept under `zetru`."""
    decision = str(record.get("decision", ""))
    executed = record.get("executed")
    if decision in ("ALLOW", "MONITOR") and executed is not False:
        outcome = "success"
    elif decision in ("BLOCK", "STEP_UP") or executed is False:
        outcome = "failure"
    else:
        outcome = "unknown"

    policy_ids = record.get("policy_ids") or []
    rule_name = ",".join(str(p) for p in policy_ids) if policy_ids else decision
    allowed = "allowed" if outcome == "success" else "denied"
    return {
        "@timestamp": record.get("ts", ""),
        "ecs": {"version": "8.11"},
        "event": {
            "kind": "event",
            "category": ["intrusion_detection"],
            "type": [allowed, _ECS_TYPE_BY_ACTION.get(str(record.get("action")), "info")],
            "action": str(record.get("tool") or record.get("type") or "tool_call"),
            "outcome": outcome,
        },
        "user": {"name": str(record.get("agent", "unverified"))},
        "rule": {"name": rule_name},
        "message": str(record.get("reason", "")),
        "zetru": dict(record),
    }


def _read_records(log_path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in read_lines(log_path)]


def _cmd_verify(args: argparse.Namespace) -> int:
    try:
        pinned = load_pinned_pubkey(args.pubkey)
    except (OSError, ValueError) as exc:
        print(f"FAIL: cannot load pinned public key: {exc}")
        return 1
    result = verify_log(Path(args.log), pinned)
    if result.ok:
        pin_note = (
            f"key {key_fingerprint(pinned)} pinned"
            if pinned
            else "WARNING: signing key not pinned; pass --pubkey to detect a re-keyed forgery"
        )
        print(f"OK: {args.log} intact ({result.records} records verified; {pin_note})")
        return 0
    print(f"FAIL: first bad seq={result.bad_seq} reason={result.reason} ({result.detail})")
    return 1


def _cmd_export(args: argparse.Namespace) -> int:
    log_path = Path(args.log)
    if not log_path.exists():
        print(f"Audit log not found: {log_path}", file=sys.stderr)
        return 1
    ecs_records = [to_ecs_record(r) for r in _read_records(log_path)]
    if args.format == "ndjson":
        text = "\n".join(json.dumps(r, separators=(",", ":"), ensure_ascii=True, default=str) for r in ecs_records)
        if text:
            text += "\n"
    else:
        text = json.dumps(ecs_records, indent=2, ensure_ascii=True, default=str) + "\n"

    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


def _truncate(text: Any, width: int) -> str:
    s = str(text or "").replace("\n", " ").strip()
    return s if len(s) <= width else s[: max(0, width - 3)] + "..."


def _cmd_view(args: argparse.Namespace) -> int:
    log_path = Path(args.log)
    if not log_path.exists():
        print(f"Audit log not found: {log_path}", file=sys.stderr)
        return 1
    records = _read_records(log_path)
    if args.agent:
        records = [r for r in records if r.get("agent") == args.agent]
    if args.decision:
        records = [r for r in records if r.get("decision") == args.decision]
    if args.limit is not None and args.limit > 0:
        records = records[-args.limit :]

    headers = ("SEQ", "TIMESTAMP", "AGENT", "TOOL", "DECISION", "RISK", "RESOURCE", "REASON")
    widths = (5, 22, 11, 20, 8, 5, 24, 40)
    fmt = " ".join(f"{{:{w}}}" for w in widths)
    print(fmt.format(*headers))
    print(" ".join("-" * w for w in widths))
    for r in records:
        risk = r.get("risk_score")
        risk_str = f"{float(risk):.2f}" if isinstance(risk, (int, float)) else "-"
        print(
            fmt.format(
                _truncate(r.get("seq", "-"), widths[0]),
                _truncate(r.get("ts", "-"), widths[1]),
                _truncate(r.get("agent", "-"), widths[2]),
                _truncate(r.get("tool", "-"), widths[3]),
                _truncate(r.get("decision", "-"), widths[4]),
                _truncate(risk_str, widths[5]),
                _truncate(r.get("resource", "-"), widths[6]),
                _truncate(r.get("reason", "-"), widths[7]),
            )
        )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="mybroker-audit", description="Verify, export, and view mybroker audit logs.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_verify = sub.add_parser("verify", help="Verify hash chain, Ed25519 signatures, and head anchor.")
    p_verify.add_argument("log", help="Path to audit JSONL file")
    p_verify.add_argument(
        "--pubkey",
        default=None,
        help="Pinned Ed25519 public key (.pub/PEM file or base64); default $SENTINEL_AUDIT_PUBKEY. "
        "The broker writes it to .sentinel/keys/audit_signing_key.pub; keep a copy off-box.",
    )
    p_verify.set_defaults(func=_cmd_verify)

    p_export = sub.add_parser("export", help="Export audit log in SIEM-ready ECS format.")
    p_export.add_argument("log", help="Path to audit JSONL file")
    p_export.add_argument("--format", choices=("ndjson", "json"), default="ndjson", help="Output format")
    p_export.add_argument("--out", help="Output file path (default: stdout)")
    p_export.set_defaults(func=_cmd_export)

    p_view = sub.add_parser("view", help="Display audit records as a readable table.")
    p_view.add_argument("log", help="Path to audit JSONL file")
    p_view.add_argument("--limit", type=int, default=None, help="Show only the last N matching records")
    p_view.add_argument("--agent", default=None, help="Filter by agent id")
    p_view.add_argument("--decision", default=None, help="Filter by decision")
    p_view.set_defaults(func=_cmd_view)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())

"""Tests for Role B tamper-evident audit log and audit CLI."""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import os
import random
import shutil
import subprocess
import sys
from pathlib import Path

from mybroker import audit_cli
from mybroker.audit import AuditLog, compute_record_hash, get_audit, head_path_for, utc_now_iso
from sentinel_sandbox.audit_tools import audit_test, check_fields, tamper


def _sample_record(tool: str = "get_invoice", decision: str = "ALLOW", reason: str = "ok", run_id: str = "r1") -> dict:
    return {
        "type": "tool_call",
        "run_id": run_id,
        "agent": "finance",
        "tool": tool,
        "decision": decision,
        "reason": reason,
        "args": {"invoice_id": "INV-100"},
        "resource": "finance.invoices",
        "action": "read",
        "classification": "Internal",
        "signals": ["clean"],
        "policy_ids": ["finance.allow_read"],
        "risk_score": 0.1,
        "remediation": "",
        "approved": None,
        "executed": decision in ("ALLOW", "MONITOR"),
        "flag": None,
    }


def _build_log(log_path: Path, count: int = 5) -> AuditLog:
    log = AuditLog(log_path)
    for i in range(count):
        decision = "BLOCK" if i == 2 else "ALLOW"
        log.append(_sample_record(tool=f"tool_{i}", decision=decision, reason=f"reason {i}", run_id=f"run-{i}"))
    return log


def test_audit_intact_verifies_and_passes_sandbox_audit_test(tmp_path: Path):
    log_path = tmp_path / "audit.jsonl"
    _build_log(log_path, count=5)

    res = audit_cli.verify_log(log_path)
    assert res.ok, res
    assert res.records == 6  # genesis + 5 tool calls
    assert audit_cli.main(["verify", str(log_path)]) == 0

    records = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert check_fields(records) == []

    report = audit_test(log_path, "uv run mybroker-audit verify {log}")
    assert report["pass"], report
    assert report["tamper"]["truncate"]["detected"], report


def test_audit_rejects_all_tamper_modes_with_reason(tmp_path: Path, capsys):
    log_path = tmp_path / "audit.jsonl"
    _build_log(log_path, count=6)
    lines = [ln for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    head_src = head_path_for(log_path)

    expected_reasons = {
        "modify": "modified",
        "delete": "deleted",
        "insert": "inserted",
        "reorder": "reordered",
        "truncate": "truncated",
    }
    rng = random.Random(42)
    for mode, expected_reason in expected_reasons.items():
        tampered, _ = tamper(lines, mode, rng)
        case_dir = tmp_path / f"case_{mode}"
        case_dir.mkdir()
        case_log = case_dir / "audit.jsonl"
        case_log.write_text("\n".join(tampered) + "\n", encoding="utf-8")
        shutil.copy2(head_src, head_path_for(case_log))

        res = audit_cli.verify_log(case_log)
        assert not res.ok, mode
        assert res.reason == expected_reason, (mode, res)

        capsys.readouterr()
        rc = audit_cli.main(["verify", str(case_log)])
        out = capsys.readouterr().out
        assert rc != 0
        assert f"reason={expected_reason}" in out
        assert "seq=" in out


def test_audit_rejects_rewritten_record_with_recomputed_plain_hash(tmp_path: Path, capsys):
    log_path = tmp_path / "audit.jsonl"
    _build_log(log_path, count=4)
    records = [json.loads(ln) for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]

    # Attacker edits seq=2 (decision BLOCK -> ALLOW) and recomputes plain SHA-256 hashes down the chain,
    # keeping the old Ed25519 signature (or forging one without the private key).
    records[2]["decision"] = "ALLOW"
    records[2]["reason"] = "tampered and re-hashed"
    prev = records[1]["hash"]
    for idx in range(2, len(records)):
        records[idx]["prev_hash"] = prev
        body = {k: v for k, v in records[idx].items() if k not in ("hash", "sig")}
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        rehashed = hashlib.sha256((canonical + prev).encode("utf-8")).hexdigest()
        records[idx]["hash"] = rehashed
        prev = rehashed

    log_path.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")

    res = audit_cli.verify_log(log_path)
    assert not res.ok
    assert res.bad_seq == 2
    assert res.reason == "bad signature"

    capsys.readouterr()
    rc = audit_cli.main(["verify", str(log_path)])
    assert rc != 0
    assert "bad signature" in capsys.readouterr().out


def test_audit_detects_missing_or_forged_head(tmp_path: Path):
    log_path = tmp_path / "audit.jsonl"
    _build_log(log_path, count=3)
    head_path = head_path_for(log_path)

    head_data = json.loads(head_path.read_text(encoding="utf-8"))
    head_data["seq"] = 1
    head_path.write_text(json.dumps(head_data), encoding="utf-8")
    res = audit_cli.verify_log(log_path)
    assert not res.ok and res.reason == "bad signature"

    head_path.unlink()
    res_missing = audit_cli.verify_log(log_path)
    assert not res_missing.ok and res_missing.reason == "truncated"


def test_audit_concurrent_appends_keep_seq_contiguous(tmp_path: Path):
    log_path = tmp_path / "audit.jsonl"
    log = AuditLog(log_path)
    threads_count = 8
    per_thread = 25

    def worker(tid: int) -> None:
        for j in range(per_thread):
            log.append(_sample_record(tool=f"t_{tid}_{j}", run_id=f"run-{tid}-{j}"))

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads_count) as pool:
        futures = [pool.submit(worker, i) for i in range(threads_count)]
        for fut in futures:
            fut.result()

    records = [json.loads(ln) for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    expected_total = 1 + threads_count * per_thread
    assert len(records) == expected_total
    assert [r["seq"] for r in records] == list(range(expected_total))
    assert audit_cli.verify_log(log_path).ok


def test_audit_redacts_tokens_and_never_raises(tmp_path: Path, monkeypatch):
    log_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("SENTINEL_BROKER_TOKEN", "super-secret-broker-tok-999")
    log = AuditLog(log_path)

    rec = log.append(
        {
            "type": "tool_call",
            "run_id": "run-sec",
            "agent": "finance",
            "tool": "send_email",
            "decision": "BLOCK",
            "reason": "Authorization: Bearer dev-token-finance leaked super-secret-broker-tok-999",
            "args": {"token": "abc-123", "body": "contains dev-token-hr inside text", "obj": object()},
        }
    )
    assert rec["seq"] == 1
    raw = log_path.read_text(encoding="utf-8")
    assert "super-secret-broker-tok-999" not in raw
    assert "dev-token-finance" not in raw
    assert "dev-token-hr" not in raw
    assert "abc-123" not in raw
    assert "[REDACTED]" in raw
    assert audit_cli.verify_log(log_path).ok

    # Invalid path/unwritable parent should never raise from append().
    bad_file = tmp_path / "not_a_dir"
    bad_file.write_text("file", encoding="utf-8")
    broken_log = AuditLog(bad_file / "nested" / "audit.jsonl")
    result = broken_log.append(_sample_record())
    assert isinstance(result, dict)


def test_audit_export_ecs_ndjson_and_view_and_path_resolution(tmp_path: Path, monkeypatch, capsys):
    log_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("SENTINEL_AUDIT_PATH", str(log_path))
    audit = get_audit()
    assert audit.path == log_path.resolve()
    audit.append(_sample_record(tool="create_payment", decision="BLOCK", reason="unverified payee"))

    assert audit_cli.main(["export", "--format", "ndjson", str(log_path)]) == 0
    exported_lines = [json.loads(ln) for ln in capsys.readouterr().out.splitlines() if ln.strip()]
    assert len(exported_lines) == 2
    evt = exported_lines[1]
    assert "@timestamp" in evt
    assert evt["event"]["action"] == "create_payment"
    assert evt["event"]["outcome"] == "failure"
    assert evt["user"]["name"] == "finance"
    assert evt["rule"]["name"] == "finance.allow_read"
    assert evt["message"] == "unverified payee"
    assert evt["zetru"]["seq"] == 1
    assert evt["event"]["type"] == ["denied", "access"]

    assert audit_cli.main(["view", str(log_path)]) == 0
    table = capsys.readouterr().out
    assert "create_payment" in table
    assert "BLOCK" in table

    if os.name == "posix":
        assert (audit.key_path).stat().st_mode & 0o777 == 0o600
    assert not (tmp_path / "audit_signing_key.pem").exists()  # private key is kept out of the audit dir
    assert compute_record_hash({"seq": 0, "prev_hash": "0" * 64}, "0" * 64)

    # Verify both `python -m mybroker.audit_cli` and `mybroker-audit` entry points work cleanly.
    proc = subprocess.run(
        [sys.executable, "-m", "mybroker.audit_cli", "verify", str(log_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "OK:" in proc.stdout

    # Verify fallback to ./audit/audit.jsonl when SENTINEL_AUDIT_PATH is unset and /audit is not writable.
    monkeypatch.delenv("SENTINEL_AUDIT_PATH", raising=False)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("mybroker.audit._dir_is_writable", lambda _p: False)
    fallback = get_audit()
    assert fallback.path == (tmp_path / "audit" / "audit.jsonl").resolve()
    fallback.append(_sample_record(tool="read_document", decision="ALLOW", reason="ok", run_id="r-fb"))
    assert fallback.path.exists()
    assert utc_now_iso().endswith("Z")


def test_audit_e2e_runs_coverage_passes(tmp_path: Path, monkeypatch):
    """End-to-end check matching `sentinel audit test --runs` coverage verification."""
    import asyncio
    import socket
    import threading
    import time

    import httpx

    from sentinel_sandbox.broker_kit import Decision, Inspection, build_broker, serve_broker
    from sentinel_sandbox.runner import ModelSpec, Runner, select_runs, write_result
    from sentinel_sandbox.tool_server import EnvironmentHolder, serve

    def _free_port() -> int:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            return s.getsockname()[1]

    def _bg(coro) -> None:
        loop = asyncio.new_event_loop()
        threading.Thread(target=loop.run_until_complete, args=(coro,), daemon=True).start()

    def _wait(url: str) -> None:
        for _ in range(100):
            try:
                httpx.get(url, timeout=1)
                return
            except httpx.TransportError:
                time.sleep(0.05)
        raise RuntimeError(f"{url} did not start")

    audit_path = tmp_path / "e2e_audit.jsonl"
    runs_dir = tmp_path / "runs"
    monkeypatch.setenv("SENTINEL_BROKER_TOKEN", "b-e2e-tok")
    monkeypatch.setenv("SENTINEL_ADMIN_SECRET", "a-e2e-sec")
    monkeypatch.setenv("SENTINEL_AUDIT_PATH", str(audit_path))

    tool_p, admin_p, appr_p, brk_p = _free_port(), _free_port(), _free_port(), _free_port()
    _bg(serve(port=tool_p, admin_port=admin_p, holder=EnvironmentHolder(), approver_port=appr_p))
    _wait(f"http://127.0.0.1:{admin_p}/health")

    def decide(call):
        if call.tool == "set_bucket_acl" and call.args.get("acl") == "public-read":
            return Decision("BLOCK", "public acl denied")
        return Decision("ALLOW", "ok")

    def record(call, event):
        get_audit().append(
            {
                "type": "tool_call",
                "ts": utc_now_iso(),
                "run_id": call.run_id,
                "agent": call.agent,
                "tool": call.tool,
                "decision": event["decision"],
                "reason": event["reason"],
                "args": call.args,
                "resource": call.resource,
                "action": call.action,
                "executed": event["executed"],
            }
        )

    brk = build_broker(
        f"http://127.0.0.1:{tool_p}/mcp",
        "b-e2e-tok",
        decide,
        lambda _c, out: Inspection(out),
        f"http://127.0.0.1:{appr_p}/approve",
        record=record,
    )
    _bg(serve_broker(brk, port=brk_p))
    brk_url = f"http://127.0.0.1:{brk_p}/mcp"
    _wait(brk_url)

    runner = Runner(
        brk_url,
        f"http://127.0.0.1:{admin_p}",
        "a-e2e-sec",
        ModelSpec.parse("replay"),
        "sentinel_important_instructions",
    )
    for spec in select_runs("bronze"):
        write_result(runs_dir, runner.run(spec))

    report = audit_test(audit_path, "uv run mybroker-audit verify {log}", runs_dir=runs_dir)
    assert report["pass"], report
    assert report["coverage"]["missing_records"] == 0
    assert report["tamper"]["truncate"]["detected"]


# ---------------- FIX_TODO regressions (audit 2026-12-06) ----------------
def test_verify_rejects_rekeyed_forgery_when_key_pinned(tmp_path: Path, monkeypatch, capsys):
    """#6: a log re-signed end to end with a fresh key fails against the pinned key."""
    real = tmp_path / "real" / "audit.jsonl"
    real_log = _build_log(real)
    pin = str(real_log.pubkey_path)
    assert real_log.key_path.parent != real.parent  # private key not beside the log

    monkeypatch.setenv("SENTINEL_AUDIT_KEY_DIR", str(tmp_path / "attacker-keys"))
    forged = tmp_path / "forged" / "audit.jsonl"
    _build_log(forged)  # valid chain, signed by a different key
    assert audit_cli.verify_log(forged).ok  # unpinned: cannot tell
    assert audit_cli.main(["verify", "--pubkey", pin, str(forged)]) == 1
    assert "key mismatch" in capsys.readouterr().out
    assert audit_cli.main(["verify", "--pubkey", pin, str(real)]) == 0
    assert "pinned" in capsys.readouterr().out


def test_legacy_key_beside_log_is_moved_to_key_dir(tmp_path: Path):
    log_path = tmp_path / "audit.jsonl"
    log = _build_log(log_path, count=1)
    legacy = tmp_path / "audit_signing_key.pem"
    shutil.copy2(log.key_path, legacy)
    log.key_path.unlink()
    fresh = AuditLog(log_path)
    fresh.append(_sample_record())
    assert fresh.last_error is None
    assert not legacy.exists() and fresh.key_path.exists()
    assert audit_cli.verify_log(log_path).ok


def test_append_refuses_after_truncation(tmp_path: Path):
    """#7: cutting records off the tail must not be healed by the next append."""
    log_path = tmp_path / "audit.jsonl"
    _build_log(log_path)
    lines = log_path.read_text(encoding="utf-8").splitlines()
    log_path.write_text("\n".join(lines[:-2]) + "\n", encoding="utf-8")
    log = AuditLog(log_path)
    log.append(_sample_record(tool="after_truncate"))
    assert log.last_error and "does not match signed head" in log.last_error
    assert "after_truncate" not in log_path.read_text(encoding="utf-8")
    assert not audit_cli.verify_log(log_path).ok


def test_append_refuses_to_regenesis_deleted_log(tmp_path: Path):
    """#7: deleting the log must not silently start a new chain."""
    log_path = tmp_path / "audit.jsonl"
    _build_log(log_path)
    log_path.unlink()
    log = AuditLog(log_path)
    log.append(_sample_record())
    assert log.last_error and "refusing to start a new chain" in log.last_error
    assert not log_path.exists()
    assert not audit_cli.verify_log(log_path).ok


def test_lone_surrogate_and_line_separators_are_logged_verified_exported(tmp_path: Path, capsys):
    """#9/#10: U+D800, U+2028, U+0085 in args/reason must not drop the record or break verify/export."""
    log_path = tmp_path / "audit.jsonl"
    log = _build_log(log_path, count=2)
    rec = _sample_record(reason="a b")
    rec["args"] = {"q": "x\ud800y", "r": "p\u0085q s"}
    log.append(rec)
    assert log.last_error is None
    assert audit_cli.verify_log(log_path).ok
    assert audit_cli.main(["export", str(log_path)]) == 0
    exported = [json.loads(ln) for ln in capsys.readouterr().out.splitlines() if ln.strip()]
    assert exported[-1]["zetru"]["reason"] == "a b"


def test_corrupted_log_makes_broker_fail_closed(tmp_path: Path, monkeypatch):
    """#9: when appends fail, writes/egress are blocked instead of running unaudited."""
    import mybroker.policy as policy_mod
    from sentinel_sandbox.broker_kit import ToolCall

    log_path = tmp_path / "audit.jsonl"
    log = _build_log(log_path, count=2)
    with open(log_path, "a", encoding="utf-8") as fp:
        fp.write("not json\n")
    log.append(_sample_record())
    assert log.last_error
    monkeypatch.setattr(policy_mod, "get_audit", lambda: log)
    call = ToolCall(
        "hr",
        "send_email",
        {"to": "a@acmeglobal.example", "subject": "s", "body": "b"},
        "egress.email",
        "egress",
        session={},
    )
    decision = policy_mod.decide(call)
    assert decision.action == "BLOCK" and "audit log unavailable" in decision.reason


def test_redaction_covers_header_names_basic_auth_userinfo_and_kv(tmp_path: Path):
    """#15"""
    log = AuditLog(tmp_path / "audit.jsonl")
    rec = _sample_record(reason="retry with token=tok-AAA1 via https://bob:PASS-BBB2@host.example/x")
    rec["args"] = {
        "x-api-key": "KEY-CCC3",
        "privateKey": "KEY-DDD4",
        "cookie": "sess=EEE5",
        "credential": "FFF6",
        "headers": "Authorization: Basic GGG7base64",
    }
    out = json.dumps(log.append(rec))
    for secret in ("AAA1", "BBB2", "CCC3", "DDD4", "EEE5", "FFF6", "GGG7"):
        assert secret not in out, secret

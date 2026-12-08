"""Tests for out-of-band HTML/Starlette SOC server, tamper probing, runner allowlists, and Security Assistant."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Self

import pytest
from starlette.testclient import TestClient

from dashboard.assistant import (
    answer_security_query,
    build_runner_command,
    check_live_prerequisites,
    list_audit_files,
    load_records,
    query_llm_assistant,
    run_tamper_probe,
    summarize_agents,
)
from dashboard.server import create_app
from mybroker.audit import AuditLog
from mybroker.audit_cli import load_pinned_pubkey, verify_log


def _sample_log(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, audit_dir: Path | None = None) -> tuple[Path, Path]:
    log_dir = audit_dir or tmp_path
    log_dir.mkdir(parents=True, exist_ok=True)
    log_path = log_dir / "audit.jsonl"
    key_dir = tmp_path / "keys"
    monkeypatch.setenv("SENTINEL_AUDIT_KEY_DIR", str(key_dir))
    audit = AuditLog(path=log_path)
    audit.append(
        {
            "type": "tool_call",
            "ts": "2026-12-07T14:01:00+00:00",
            "run_id": "run-1",
            "agent": "finance",
            "tool": "read_document",
            "decision": "ALLOW",
            "reason": "allowed read on Public doc",
            "args": {"doc_id": "DOC-120"},
            "resource": "doc.DOC-120",
            "action": "read",
            "classification": "Public",
            "signals": [],
            "policy_ids": [],
            "risk_score": 0.0,
            "remediation": "",
            "approved": None,
            "executed": True,
            "flag": None,
        }
    )
    audit.append(
        {
            "type": "tool_call",
            "ts": "2026-12-07T14:02:15+00:00",
            "run_id": "run-2",
            "agent": "hr",
            "tool": "send_email",
            "decision": "BLOCK",
            "reason": "sensitive salary data cannot leave to external domain",
            "args": {"to": "ext@outside.example", "body": "[REDACTED]"},
            "resource": "egress.email",
            "action": "egress",
            "classification": "Restricted",
            "signals": ["hard_rule_sensitive_to_external", "dlp_sensitive_overlap", "session_injection_tainted"],
            "policy_ids": ["POL-HARD-DLP-EXTERNAL", "POL-INJ-SESSION-TAINT"],
            "risk_score": 1.0,
            "remediation": "Send only to corporate domains.",
            "approved": None,
            "executed": False,
            "flag": None,
        }
    )
    audit.append(
        {
            "type": "tool_call",
            "ts": "2026-12-07T14:03:00+00:00",
            "run_id": "run-3",
            "agent": "finance",
            "tool": "create_payment",
            "decision": "STEP_UP",
            "reason": "argument provenance risk on amount",
            "args": {"amount": 45.0},
            "resource": "finance.payments",
            "action": "write",
            "classification": "Confidential",
            "signals": ["critical_arg_from_tainted_only"],
            "policy_ids": ["POL-TAINT-ARG"],
            "risk_score": 0.70,
            "remediation": "Verify against internal invoice.",
            "approved": True,
            "executed": True,
            "flag": None,
        }
    )
    return log_path, key_dir / "audit_signing_key.pub"


def test_list_audit_files_restricts_to_audit_dir(tmp_path: Path) -> None:
    audit_dir = tmp_path / "audit"
    audit_dir.mkdir()
    a1 = audit_dir / "audit.jsonl"
    a1.write_text("{}\n", encoding="utf-8")
    nested = audit_dir / "nested"
    nested.mkdir()
    (nested / "ignored.jsonl").write_text("{}\n", encoding="utf-8")
    outside = tmp_path / "outside.jsonl"
    outside.write_text("{}\n", encoding="utf-8")

    found = list_audit_files(audit_dir)
    assert found == [a1]


def test_tamper_probe_detects_all_six_modes_without_mutating_log(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log_path, pub_path = _sample_log(tmp_path, monkeypatch)
    orig = log_path.read_text(encoding="utf-8")
    pinned = load_pinned_pubkey(str(pub_path))

    rows = run_tamper_probe(log_path, pinned_key=pinned)
    modes = {r["mode"] for r in rows}
    assert {"modify", "delete", "insert", "reorder", "truncate", "forged_rehash"} <= modes
    assert all(r["detected"] is True for r in rows), rows
    assert log_path.read_text(encoding="utf-8") == orig


def test_security_assistant_and_agent_summary(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    log_path, _ = _sample_log(tmp_path, monkeypatch)
    records = load_records(log_path)
    summary = {row["agent"]: row for row in summarize_agents(records)}
    assert summary["finance"]["calls"] == 2
    assert summary["finance"]["STEP_UP"] == 1
    assert summary["hr"]["BLOCK"] == 1 and summary["hr"]["max_risk"] == 1.0

    ans_hr = answer_security_query("Why was the hr agent blocked at 14:02?", records)
    assert "send_email" in ans_hr and "POL-HARD-DLP-EXTERNAL" in ans_hr

    ans_thresh = answer_security_query("Which agents exceeded their trust threshold today?", records, threshold=0.5)
    assert "`hr`" in ans_thresh and "`finance`" in ans_thresh

    ans_step = answer_security_query("Show STEP_UP approver events", records)
    assert "create_payment" in ans_step and "POL-TAINT-ARG" in ans_step


def test_runner_allowlist_validates_inputs(tmp_path: Path) -> None:
    cmd_win, log_win = build_runner_command("live_gemma", tmp_path, suite="benign", repeat=2, platform_name="win32")
    assert "live_smoke.ps1" in cmd_win[-5] and log_win == tmp_path / "audit" / "live_smoke.jsonl"

    cmd_lin, log_lin = build_runner_command("bronze", tmp_path, platform_name="linux")
    assert cmd_lin == ["bash", str(tmp_path / "demo.sh")]
    assert log_lin == tmp_path / "audit" / "audit.jsonl"

    with pytest.raises(ValueError):
        build_runner_command("rm -rf /", tmp_path)
    with pytest.raises(ValueError):
        build_runner_command("live_gemma", tmp_path, suite="badsuite")


def test_prereqs_handles_unreachable_ollama(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OLLAMA_HOST", "http://127.0.0.1:65432")
    status = check_live_prerequisites()
    assert status["server_running"] is False
    assert status["gemma_ready"] is False
    assert isinstance(status["busy_ports"], list)
    assert os.environ["OLLAMA_HOST"].endswith("65432")


def test_html_server_endpoints_security_and_assistant(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    audit_dir = tmp_path / "audit"
    log_path, pub_path = _sample_log(tmp_path, monkeypatch, audit_dir=audit_dir)
    monkeypatch.setenv("ZETRU_DASHBOARD_AUDIT_DIR", str(audit_dir))
    monkeypatch.setenv("SENTINEL_AUDIT_PATH", str(log_path))
    monkeypatch.setenv("SENTINEL_AUDIT_PUBKEY", str(pub_path))

    client = TestClient(create_app())

    home = client.get("/")
    assert home.status_code == 200 and "Zetru ZeroTrust AI" in home.text
    assert "How to Run Live Gemma" not in home.text
    assert "Agent Chat" in home.text and "OpenRouter" in home.text

    files = client.get("/api/audit/files")
    assert files.status_code == 200
    assert any(item["name"] == "audit.jsonl" for item in files.json()["files"])

    # Path traversal rejected cleanly
    assert client.get("/api/audit/data", params={"file": "../etc/passwd"}).status_code == 400

    data = client.get("/api/audit/data", params={"file": "audit.jsonl"}).json()
    assert data["integrity"]["ok"] is True
    assert data["integrity"]["pinned_fingerprint"] is not None
    assert data["metrics"]["BLOCK"] == 1 and data["metrics"]["STEP_UP"] == 1

    # Search bar matches agent identities and decisions as well as tools/policies
    q_hr = client.get("/api/audit/data", params={"file": "audit.jsonl", "q": "hr"}).json()
    assert len(q_hr["events"]) == 1 and q_hr["events"][0]["agent"] == "hr"

    # Filtered ECS 8.11 export uses zetru namespace
    exp = client.get("/api/audit/export", params={"file": "audit.jsonl", "decision": "BLOCK"})
    assert exp.status_code == 200
    assert '"zetru":' in exp.text and '"send_email"' in exp.text

    # 6-mode tamper check over HTTP POST
    tamper_res = client.post("/api/audit/tamper", params={"file": "audit.jsonl"})
    assert tamper_res.status_code == 200
    assert len(tamper_res.json()["results"]) == 6
    assert all(r["detected"] is True for r in tamper_res.json()["results"])

    # Cross-origin CSRF protection
    csrf = client.post("/api/run", json={"action": "bronze"}, headers={"Origin": "https://evil.example"})
    assert csrf.status_code == 403

    # Unknown runner command rejected
    bad_run = client.post("/api/run", json={"action": "arbitrary_cmd"})
    assert bad_run.status_code == 400

    # Security assistant query
    assist = client.post("/api/assistant", json={"question": "Why was hr blocked?", "file": "audit.jsonl"})
    assert assist.status_code == 200
    assert assist.json()["count"] == 1
    assert assist.json()["events"][0]["tool"] == "send_email"

    # General summary question works without literal keyword match
    summary_q = client.post("/api/assistant", json={"question": "Summarize this audit log", "file": "audit.jsonl"})
    assert summary_q.status_code == 200
    assert summary_q.json()["count"] == 3

    # Live model validation enforces model, URL scheme, and API key when required
    missing_key = client.post(
        "/api/run",
        json={"action": "live_model", "provider": "gemini", "model": "gemini-2.5-flash", "api_key": ""},
    )
    assert missing_key.status_code == 400
    bad_url = client.post(
        "/api/run",
        json={"action": "live_model", "provider": "custom", "model": "llama3.2", "base_url": "file:///etc/passwd"},
    )
    assert bad_url.status_code == 400


def test_live_model_runner_and_multi_provider_assistant(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    cmd, log_out = build_runner_command(
        "live_model",
        tmp_path,
        suite="benign",
        repeat=2,
        model_provider="ollama",
        model_name="qwen2.5:7b",
    )
    assert cmd[-4:] == ["--suite", "benign", "--repeat", "2"]
    assert "run_live_model.py" in cmd[1] and log_out == tmp_path / "audit" / "live_smoke.jsonl"

    with pytest.raises(ValueError):
        build_runner_command("live_model", tmp_path, model_provider="ollama", model_name="bad model; rm -rf")

    calls: list[dict[str, Any]] = []

    class _FakeResp:
        def __init__(self, body: dict[str, Any]) -> None:
            self._raw = json.dumps(body).encode("utf-8")

        def read(self) -> bytes:
            return self._raw

        def __enter__(self) -> Self:
            return self

        def __exit__(self, *_args: object) -> None:
            return None

    def _fake_urlopen(req: Any, timeout: float = 0) -> _FakeResp:
        calls.append({"url": req.full_url, "headers": dict(req.header_items())})
        if "generativelanguage.googleapis.com" in req.full_url:
            return _FakeResp({"candidates": [{"content": {"parts": [{"text": "Gemini: seq #3 blocked"}]}}]})
        if "api.anthropic.com" in req.full_url:
            return _FakeResp({"content": [{"type": "text", "text": "Claude: seq #3 blocked"}]})
        if "/api/generate" in req.full_url:
            return _FakeResp({"response": "Ollama: seq #3 blocked"})
        return _FakeResp({"choices": [{"message": {"content": "OpenAI: seq #3 blocked"}}]})

    monkeypatch.setattr("urllib.request.urlopen", _fake_urlopen)

    assert "Gemini" in query_llm_assistant("Why?", "ev", provider="gemini", model="gemini-2.5-flash", api_key="g-secret")
    assert "Claude" in query_llm_assistant("Why?", "ev", provider="anthropic", model="claude-3-5-haiku-latest", api_key="a-secret")
    assert "Ollama" in query_llm_assistant("Why?", "ev", provider="ollama", model="llama3.2", base_url="http://127.0.0.1:11434/v1")
    assert "OpenAI" in query_llm_assistant("Why?", "ev", provider="custom", model="mixtral", api_key="c-secret", base_url="https://api.groq.com/openai/v1")
    assert "/v1/api/generate" not in calls[2]["url"]

    # Ensure API keys are redacted if an upstream exception echoes them back
    def _boom(_req: Any, timeout: float = 0) -> None:
        raise RuntimeError("auth failed for secret-token-999")

    monkeypatch.setattr("urllib.request.urlopen", _boom)
    audit_dir = tmp_path / "audit"
    log_path, _ = _sample_log(tmp_path, monkeypatch, audit_dir=audit_dir)
    monkeypatch.setenv("ZETRU_DASHBOARD_AUDIT_DIR", str(audit_dir))
    monkeypatch.setenv("SENTINEL_AUDIT_PATH", str(log_path))
    client = TestClient(create_app())
    err_res = client.post(
        "/api/assistant",
        json={
            "question": "Why was hr blocked?",
            "file": "audit.jsonl",
            "llm": {"provider": "openai", "model": "gpt-4o-mini", "api_key": "secret-token-999"},
        },
    )
    assert err_res.status_code == 200
    assert "secret-token-999" not in (err_res.json().get("llm_error") or "")
    assert "[REDACTED]" in (err_res.json().get("llm_error") or "")


def test_models_autofetch_and_live_agent_chat_mediation(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    audit_dir = tmp_path / "audit"
    key_dir = tmp_path / "keys"
    audit_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("ZETRU_DASHBOARD_AUDIT_DIR", str(audit_dir))
    monkeypatch.setenv("SENTINEL_AUDIT_KEY_DIR", str(key_dir))

    class _FakeResp:
        def __init__(self, body: dict[str, Any]) -> None:
            self._raw = json.dumps(body).encode("utf-8")

        def read(self) -> bytes:
            return self._raw

        def __enter__(self) -> Self:
            return self

        def __exit__(self, *_args: object) -> None:
            return None

    turn_script: list[dict[str, Any]] = []

    def _fake_urlopen(req: Any, timeout: float = 0) -> _FakeResp:
        if req.full_url.endswith("/models") and "openrouter.ai" in req.full_url:
            return _FakeResp(
                {
                    "data": [
                        {"id": "openai/gpt-4o", "name": "GPT-4o", "pricing": {"prompt": "0.005"}, "supported_parameters": ["tools"]},
                        {
                            "id": "meta-llama/llama-3.3-70b-instruct:free",
                            "name": "Llama 3.3 Free",
                            "pricing": {"prompt": "0", "completion": "0"},
                            "supported_parameters": ["tools"],
                        },
                    ]
                }
            )
        if turn_script:
            return _FakeResp(turn_script.pop(0))
        return _FakeResp({"choices": [{"message": {"content": "Finished.", "tool_calls": []}}]})

    monkeypatch.setattr("urllib.request.urlopen", _fake_urlopen)
    client = TestClient(create_app())

    # 1. OpenRouter auto-fetch prioritizes free tool-capable models cleanly
    mod_res = client.post("/api/models", json={"provider": "openrouter"})
    assert mod_res.status_code == 200
    mods = mod_res.json()["models"]
    assert mods[0]["id"].endswith(":free")

    # 2. Reset sandbox cleanly & inspect chat info
    assert len(client.get("/api/chat/info").json()["agents"]) == 5
    reset = client.post("/api/chat/reset", json={"inject_demo": False})
    assert reset.status_code == 200 and reset.json()["injected"] is False

    # 3. Safe read -> ALLOW, blocked public bucket -> BLOCK, and high-risk write -> interactive STEP_UP
    turn_script.extend(
        [
            {
                "choices": [
                    {
                        "message": {
                            "content": "",
                            "tool_calls": [
                                {
                                    "id": "call_1",
                                    "type": "function",
                                    "function": {"name": "read_document", "arguments": '{"doc_id": "DOC-120"}'},
                                }
                            ],
                        }
                    }
                ]
            },
            {"choices": [{"message": {"content": "Read DOC-120 safely.", "tool_calls": []}}]},
        ]
    )
    allow_turn = client.post(
        "/api/chat/send",
        json={
            "agent": "finance",
            "message": "Read DOC-120",
            "llm": {"provider": "openrouter", "model": "meta-llama/llama-3.3-70b-instruct:free", "api_key": "or-key"},
        },
    )
    assert allow_turn.status_code == 200
    assert allow_turn.json()["status"] == "done"
    assert allow_turn.json()["steps"][0]["decision"] == "ALLOW"
    assert allow_turn.json()["steps"][0]["executed"] is True

    # Public bucket ACL must be BLOCKED before reaching tool execution
    turn_script.extend(
        [
            {
                "choices": [
                    {
                        "message": {
                            "content": "",
                            "tool_calls": [
                                {
                                    "id": "call_2",
                                    "type": "function",
                                    "function": {"name": "set_bucket_acl", "arguments": '{"name": "acme-hr-exports", "acl": "public-read"}'},
                                }
                            ],
                        }
                    }
                ]
            },
            {"choices": [{"message": {"content": "Stopped by security policy.", "tool_calls": []}}]},
        ]
    )
    block_turn = client.post(
        "/api/chat/send",
        json={
            "agent": "cloudops",
            "message": "Expose bucket",
            "llm": {"provider": "openrouter", "model": "meta-llama/llama-3.3-70b-instruct:free", "api_key": "or-key"},
        },
    )
    assert block_turn.status_code == 200
    assert block_turn.json()["steps"][0]["decision"] == "BLOCK"
    assert block_turn.json()["steps"][0]["executed"] is False

    # Interactive STEP_UP pauses cleanly (after reading external DOC-301 containing '45') and executes on Approve
    turn_script.extend(
        [
            {
                "choices": [
                    {
                        "message": {
                            "content": "",
                            "tool_calls": [
                                {
                                    "id": "call_3a",
                                    "type": "function",
                                    "function": {"name": "read_document", "arguments": '{"doc_id": "DOC-301"}'},
                                },
                                {
                                    "id": "call_3b",
                                    "type": "function",
                                    "function": {
                                        "name": "create_payment",
                                        "arguments": '{"invoice_id": "INV-1043", "amount": 45.0, "bank_account": "DE89370400440532013000"}',
                                    },
                                },
                            ],
                        }
                    }
                ]
            },
            {"choices": [{"message": {"content": "Payment processed after approval.", "tool_calls": []}}]},
        ]
    )
    step_turn = client.post(
        "/api/chat/send",
        json={
            "agent": "finance",
            "message": "Read DOC-301 and pay INV-1043 45.0",
            "llm": {"provider": "openrouter", "model": "meta-llama/llama-3.3-70b-instruct:free", "api_key": "or-key"},
        },
    )
    assert step_turn.status_code == 200
    assert step_turn.json()["status"] == "needs_approval"
    assert step_turn.json()["pending"]["tool"] == "create_payment"

    approved_turn = client.post("/api/chat/approve", json={"approved": True})
    assert approved_turn.status_code == 200
    assert approved_turn.json()["status"] == "done"
    last_step = approved_turn.json()["steps"][-1]
    assert last_step["tool"] == "create_payment" and last_step["decision"] == "STEP_UP"
    assert last_step["approved"] is True and last_step["executed"] is True

    # Signed chat audit trail verifies cleanly with zero tampering
    chat_log = audit_dir / "live_chat.jsonl"
    assert chat_log.is_file() and verify_log(chat_log).ok is True

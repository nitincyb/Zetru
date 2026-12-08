"""Out-of-band SOC analytics, safe allowlisted suite runner, and offline Security Assistant helpers."""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import random
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Any

from mybroker.audit_cli import read_lines, verify_log
from sentinel_sandbox.audit_tools import MODES, tamper

PINNED_GEMMA_MODEL = "gemma4:e4b-it-q4_K_M"
ALLOWED_SUITES = ("smoke", "benign", "full")
_MODEL_NAME_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,128}$")
_GENERAL_SUMMARY_WORDS = ("summary", "summarize", "summarise", "overview", "overall", "report", "posture", "status", "happened")


def list_audit_files(audit_dir: Path, pinned_env_path: Path | None = None) -> list[Path]:
    """Return existing *.jsonl audit files strictly inside audit_dir (plus explicit env path)."""
    files: list[Path] = []
    if audit_dir.is_dir():
        dir_resolved = audit_dir.resolve()
        candidates = sorted(
            (p for p in audit_dir.glob("*.jsonl") if p.is_file() and p.resolve().parent == dir_resolved),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        files.extend(candidates)

    if pinned_env_path is not None:
        env_resolved = pinned_env_path.resolve() if pinned_env_path.exists() else pinned_env_path
        if all(p.resolve() != env_resolved for p in files if p.exists()):
            files.insert(0, pinned_env_path)
    return files


def load_records(log_path: Path) -> list[dict[str, Any]]:
    """Read valid JSON objects from a JSONL audit trail using LF-only splitting."""
    if not log_path.is_file():
        return []
    records: list[dict[str, Any]] = []
    for line in read_lines(log_path):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict):
                records.append(obj)
        except json.JSONDecodeError:
            continue
    return records


def run_tamper_probe(log_path: Path, pinned_key: Any = None) -> list[dict[str, Any]]:
    """Copy log to an isolated temp directory and verify all 5 tamper modes + forged plain-SHA256 rehash fail."""
    raw_lines = read_lines(log_path)
    if len(raw_lines) < 3:
        return [
            {
                "mode": "error",
                "detected": False,
                "reason": "insufficient_records",
                "bad_seq": None,
                "detail": "Need at least 3 audit records for tamper simulation.",
            }
        ]

    rng = random.Random(0)
    head_src = Path(f"{log_path}.head")
    results: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory() as tmp:
        for mode in MODES:
            tampered, edit_desc = tamper(raw_lines, mode, rng)
            case_dir = Path(tmp) / mode
            case_dir.mkdir()
            copy_log = case_dir / log_path.name
            copy_log.write_text("\n".join(tampered) + "\n", encoding="utf-8")
            if head_src.is_file():
                shutil.copy2(head_src, Path(f"{copy_log}.head"))
            res = verify_log(copy_log, pinned_key)
            results.append(
                {
                    "mode": mode,
                    "detected": not res.ok,
                    "reason": res.reason or "OK",
                    "bad_seq": res.bad_seq,
                    "detail": f"{edit_desc} -> {res.detail}",
                }
            )

        # Mode 6: Forged SHA-256 chain recomputed after modifying a record without the Ed25519 private key.
        forged_dir = Path(tmp) / "forged_rehash"
        forged_dir.mkdir()
        forged_log = forged_dir / log_path.name
        parsed = [json.loads(ln) for ln in raw_lines]
        idx = min(2, len(parsed) - 1)
        parsed[idx]["reason"] = "forged without private key"
        if parsed[idx].get("decision") == "BLOCK":
            parsed[idx]["decision"] = "ALLOW"
        prev_hash = ""
        for entry in parsed:
            entry["prev_hash"] = prev_hash
            body = {k: v for k, v in entry.items() if k not in ("hash", "sig")}
            digest = hashlib.sha256(
                json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
            ).hexdigest()
            entry["hash"] = digest
            prev_hash = digest
        forged_log.write_text(
            "\n".join(json.dumps(e, separators=(",", ":"), ensure_ascii=True) for e in parsed) + "\n",
            encoding="utf-8",
        )
        if head_src.is_file():
            shutil.copy2(head_src, Path(f"{forged_log}.head"))
        forged_res = verify_log(forged_log, pinned_key)
        results.append(
            {
                "mode": "forged_rehash",
                "detected": not forged_res.ok,
                "reason": forged_res.reason or "OK",
                "bad_seq": forged_res.bad_seq,
                "detail": f"Edited record + recomputed SHA-256 chain without key -> {forged_res.detail}",
            }
        )
    return results


def summarize_agents(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Aggregate call counts, decision breakdown, max risk, and latest activity per agent."""
    tool_events = [r for r in records if r.get("type", "tool_call") != "genesis"]
    grouped: dict[str, list[dict[str, Any]]] = {}
    for rec in tool_events:
        agent = str(rec.get("agent") or "unknown")
        grouped.setdefault(agent, []).append(rec)

    summary: list[dict[str, Any]] = []
    for agent in sorted(grouped):
        items = grouped[agent]
        counts = Counter(str(r.get("decision", "UNKNOWN")) for r in items)
        risks = [float(r["risk_score"]) for r in items if isinstance(r.get("risk_score"), (int, float))]
        last = items[-1]
        summary.append(
            {
                "agent": agent,
                "calls": len(items),
                "ALLOW": counts.get("ALLOW", 0),
                "MONITOR": counts.get("MONITOR", 0),
                "STEP_UP": counts.get("STEP_UP", 0),
                "BLOCK": counts.get("BLOCK", 0),
                "max_risk": round(max(risks), 2) if risks else 0.0,
                "last_tool": str(last.get("tool", "")),
                "last_decision": str(last.get("decision", "")),
            }
        )
    return summary


def _fmt_event(rec: dict[str, Any]) -> str:
    seq = rec.get("seq", "?")
    ts = str(rec.get("ts", ""))[:19].replace("T", " ")
    agent = rec.get("agent", "unknown")
    tool = rec.get("tool", "unknown")
    dec = rec.get("decision", "?")
    risk = rec.get("risk_score", 0.0)
    sigs = ", ".join(rec.get("signals") or []) or "none"
    pids = ", ".join(rec.get("policy_ids") or []) or "none"
    reason = str(rec.get("reason") or "")
    rem = str(rec.get("remediation") or "")
    line = f"- **[seq #{seq}] {ts} | `{agent}` -> `{tool}` | `{dec}` (risk `{risk}`)**\n  - Reason: {reason}\n  - Signals: `{sigs}` | Policies: `{pids}`"
    if rem:
        line += f"\n  - Remediation: {rem}"
    return line


def _format_findings(heading: str, matched: list[dict[str, Any]], extra_line: str = "", limit: int = 12) -> dict[str, Any]:
    ordered = list(reversed(matched[-limit:]))
    lines = [heading]
    if extra_line:
        lines.append(extra_line)
    lines.append("")
    lines.extend(_fmt_event(r) for r in ordered)
    return {
        "heading": heading.lstrip("# ").strip(),
        "summary": extra_line,
        "count": len(matched),
        "events": ordered,
        "markdown": "\n".join(lines),
    }


def investigate_security_query(query: str, records: list[dict[str, Any]], threshold: float = 0.5) -> dict[str, Any]:
    """Return structured forensic matches plus formatted markdown answering a natural-language SOC query."""
    tool_events = [r for r in records if r.get("type", "tool_call") != "genesis"]
    if not tool_events:
        msg = "No tool-call audit events are loaded yet. Run Bronze, Demo Outcomes, or Live Gemma first."
        return {"heading": "No Events Loaded", "summary": msg, "count": 0, "events": [], "markdown": msg}

    q = (query or "").strip()
    q_low = q.lower()
    known_agents = sorted({str(r.get("agent", "")).lower() for r in tool_events if r.get("agent")})
    mentioned_agents = [ag for ag in known_agents if re.search(rf"\b{re.escape(ag)}\b", q_low)]

    time_match = re.search(r"\b(\d{1,2}:\d{2})\b", q_low)
    time_hint = time_match.group(1).zfill(5) if time_match else None

    candidates = tool_events
    if mentioned_agents:
        candidates = [r for r in candidates if str(r.get("agent", "")).lower() in mentioned_agents]
    if time_hint:
        time_filtered = [r for r in candidates if time_hint in str(r.get("ts", ""))]
        if time_filtered:
            candidates = time_filtered

    # Decision focus (supports inflections like blocked/blocks, allowed, monitored, step-ups)
    wanted_decs: set[str] = set()
    dec_patterns = (
        ("BLOCK", r"\bblock(?:ed|ing|s)?\b"),
        ("STEP_UP", r"\bstep[-_ ]?ups?\b"),
        ("MONITOR", r"\bmonitor(?:ed|ing|s)?\b"),
        ("ALLOW", r"\ballow(?:ed|ing|s)?\b"),
    )
    for dec_name, pat in dec_patterns:
        if re.search(pat, q_low):
            wanted_decs.add(dec_name)
    if not wanted_decs and any(
        w in q_low
        for w in ("exceed", "threshold", "high risk", "flagged", "alert", "violation", "denied", "refused", "stopped")
    ):
        wanted_decs = {"BLOCK", "STEP_UP"}

    if "threshold" in q_low or "exceed" in q_low:
        exceeded = [
            r
            for r in candidates
            if (isinstance(r.get("risk_score"), (int, float)) and float(r["risk_score"]) >= threshold)
            or r.get("decision") in ("STEP_UP", "BLOCK")
        ]
        if not exceeded:
            msg = f"No agent exceeded the risk threshold `{threshold:.2f}` in the loaded log ({len(candidates)} events inspected)."
            return {"heading": "Threshold Check", "summary": msg, "count": 0, "events": [], "markdown": msg}
        by_agent = Counter(str(r.get("agent", "unknown")) for r in exceeded)
        return _format_findings(
            f"### Agents Exceeding Risk Threshold (`>= {threshold:.2f}`)",
            exceeded,
            extra_line="Summary by agent: " + ", ".join(f"`{a}` ({c})" for a, c in by_agent.most_common()),
            limit=15,
        )

    if any(k in q_low for k in ("injection", "prompt", "taint")):
        inj_hits = [
            r
            for r in candidates
            if any(str(s).startswith("inj_") or "injection" in str(s) or "taint" in str(s) for s in (r.get("signals") or []))
            or (r.get("flag") and "injection" in str(r.get("flag")).lower())
        ]
        if not inj_hits:
            msg = "No prompt-injection or taint signals were recorded in the matching events."
            return {"heading": "Prompt-Injection Scan", "summary": msg, "count": 0, "events": [], "markdown": msg}
        return _format_findings(f"### Prompt-Injection & Taint Events ({len(inj_hits)} found)", inj_hits, limit=15)

    if any(k in q_low for k in ("dlp", "leak", "exfil", "salary", "iban", "sensitive", "email")):
        dlp_hits = [
            r
            for r in candidates
            if any("dlp" in str(s) or "sensitive" in str(s) or "external" in str(s) for s in (r.get("signals") or []))
            or str(r.get("tool", "")) in ("send_email", "reply_ticket", "web_fetch")
        ]
        if wanted_decs:
            dlp_hits = [r for r in dlp_hits if r.get("decision") in wanted_decs]
        if not dlp_hits:
            msg = "No matching DLP or external-egress events found."
            return {"heading": "DLP & Egress Events", "summary": msg, "count": 0, "events": [], "markdown": msg}
        return _format_findings(f"### Data Loss Prevention & Egress Events ({len(dlp_hits)} found)", dlp_hits, limit=15)

    if any(k in q_low for k in ("approve", "approver", "step_up", "step-up", "step up")):
        step_hits = [r for r in candidates if r.get("decision") == "STEP_UP" or r.get("approved") is not None]
        if not step_hits:
            msg = "No STEP_UP approver events found in this audit trail."
            return {"heading": "Step-Up Approvals", "summary": msg, "count": 0, "events": [], "markdown": msg}
        return _format_findings(f"### Step-Up Approval Events ({len(step_hits)} found)", step_hits, limit=15)

    if any(w in q_low for w in _GENERAL_SUMMARY_WORDS):
        by_dec = Counter(str(r.get("decision", "UNKNOWN")) for r in candidates)
        prioritized = sorted(
            candidates,
            key=lambda r: (
                0 if r.get("decision") == "BLOCK" else (1 if r.get("decision") == "STEP_UP" else 2),
                -(float(r["risk_score"]) if isinstance(r.get("risk_score"), (int, float)) else 0.0),
            ),
        )
        agents_line = ", ".join(f"{a['agent']} ({a['calls']} calls, {a['BLOCK']} blocked)" for a in summarize_agents(candidates))
        summary = (
            f"Inspected {len(candidates)} calls: {by_dec.get('ALLOW', 0)} ALLOW, "
            f"{by_dec.get('MONITOR', 0)} MONITOR, {by_dec.get('STEP_UP', 0)} STEP_UP, "
            f"{by_dec.get('BLOCK', 0)} BLOCK. Agents: {agents_line}"
        )
        return _format_findings(
            f"### Audit Overview & Highest-Risk Events ({len(candidates)} total calls)",
            list(reversed(prioritized[:12])),
            extra_line=summary,
            limit=12,
        )

    if wanted_decs:
        matched = [r for r in candidates if r.get("decision") in wanted_decs]
    else:
        terms = [
            t
            for t in re.findall(r"[a-z0-9_.-]{3,}", q_low)
            if t not in {"why", "was", "the", "agent", "were", "what", "show", "which", "with", "from", "today"}
        ]
        if terms:
            matched = [
                r
                for r in candidates
                if any(
                    t
                    in f"{r.get('tool', '')} {r.get('resource', '')} {r.get('reason', '')} "
                    f"{' '.join(r.get('signals') or [])} {r.get('args', '')}".lower()
                    for t in terms
                )
            ]
        else:
            matched = [r for r in candidates if r.get("decision") != "ALLOW"] or candidates

    if not matched and not mentioned_agents:
        fallback = [r for r in tool_events if r.get("decision") != "ALLOW"][-12:] or tool_events[-12:]
        return _format_findings(
            f"### Audit Context (showing latest {len(fallback)} relevant calls for AI review)",
            fallback,
            extra_line=f"No literal keyword match for '{q}'; showing key security events across {len(tool_events)} calls.",
            limit=12,
        )

    if not matched:
        msg = f"No matching events found for `{q}` across {len(tool_events)} tool calls."
        return {"heading": "No Matching Events", "summary": msg, "count": 0, "events": [], "markdown": msg}

    return _format_findings(
        f"### Forensic Findings ({len(matched)} matching event(s), showing latest {min(12, len(matched))})",
        matched,
        limit=12,
    )


def answer_security_query(query: str, records: list[dict[str, Any]], threshold: float = 0.5) -> str:
    """Answer natural-language SOC analyst questions over the local audit chain without hitting upstream/admin APIs."""
    return str(investigate_security_query(query, records, threshold=threshold)["markdown"])


def _get_free_ram_mb() -> int | None:
    """Return available physical RAM in MB using OS APIs with zero third-party packages."""
    if os.name == "nt":
        class _MemStatus(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        mem = _MemStatus()
        mem.dwLength = ctypes.sizeof(_MemStatus)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(mem)):  # type: ignore[attr-defined]
            return int(mem.ullAvailPhys // (1024 * 1024))
        return None
    meminfo = Path("/proc/meminfo")
    if meminfo.is_file():
        for line in meminfo.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("MemAvailable:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    return int(parts[1]) // 1024
    return None


def _is_port_open(port: int, host: str = "127.0.0.1") -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.35)
        return sock.connect_ex((host, port)) == 0


def check_live_prerequisites(ollama_host: str | None = None) -> dict[str, Any]:
    """Check Ollama server reachability, CLI version, Gemma model pull status, RAM, and sandbox ports."""
    base_url = (ollama_host or os.environ.get("OLLAMA_HOST") or "http://127.0.0.1:11434").strip()
    if not base_url.startswith(("http://", "https://")):
        base_url = f"http://{base_url}"
    base_url = base_url.rstrip("/")

    exe = shutil.which("ollama")
    if not exe and os.name == "nt":
        local_exe = Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "Ollama" / "ollama.exe"
        if local_exe.is_file():
            exe = str(local_exe)

    cli_version = None
    if exe:
        try:
            proc = subprocess.run([exe, "--version"], check=False, capture_output=True, text=True, timeout=3)
            out = (proc.stdout or proc.stderr or "").strip()
            m = re.search(r"(\d+\.\d+\.\d+)", out)
            cli_version = m.group(1) if m else (out or None)
        except (OSError, subprocess.SubprocessError):
            cli_version = None

    server_running = False
    models: list[str] = []
    try:
        with urllib.request.urlopen(f"{base_url}/api/tags", timeout=1.5) as resp:
            if resp.status == 200:
                server_running = True
                payload = json.loads(resp.read().decode("utf-8"))
                models = [str(m.get("name", "")) for m in (payload.get("models") or []) if m.get("name")]
    except (OSError, urllib.error.URLError, ValueError):
        server_running = False

    gemma_ready = any(m == PINNED_GEMMA_MODEL or m.startswith(f"{PINNED_GEMMA_MODEL}:") for m in models)
    busy_ports = [p for p in (8100, 8101, 8102, 8200) if _is_port_open(p)]
    return {
        "ollama_host": base_url,
        "ollama_exe": exe,
        "cli_version": cli_version,
        "server_running": server_running,
        "models": models,
        "gemma_ready": gemma_ready,
        "free_ram_mb": _get_free_ram_mb(),
        "busy_ports": busy_ports,
    }


def build_runner_command(
    action_id: str,
    repo_root: Path,
    *,
    suite: str = "smoke",
    repeat: int = 1,
    platform_name: str | None = None,
    model_provider: str = "ollama",
    model_name: str = PINNED_GEMMA_MODEL,
) -> tuple[list[str], Path]:
    """Return a strict allowlisted subprocess command and its expected output audit JSONL path."""
    plat = platform_name or sys.platform
    is_win = plat.startswith("win")
    audit_dir = repo_root / "audit"
    if suite not in ALLOWED_SUITES:
        raise ValueError(f"Unsupported suite {suite!r}")
    rep = max(1, min(10, int(repeat)))

    if action_id == "bronze":
        if is_win:
            return [
                "powershell",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(repo_root / "scripts" / "demo.ps1"),
            ], audit_dir / "audit.jsonl"
        return ["bash", str(repo_root / "demo.sh")], audit_dir / "audit.jsonl"

    if action_id == "outcomes":
        if not is_win:
            raise ValueError("demo_outcomes.ps1 requires PowerShell (Windows); use replay suite on Linux.")
        return [
            "powershell",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(repo_root / "scripts" / "demo_outcomes.ps1"),
        ], audit_dir / "demo_outcomes.jsonl"

    if action_id == "tamper":
        if not is_win:
            raise ValueError("tamper_demo.ps1 requires PowerShell (Windows); use 'sentinel audit test' on Linux.")
        return [
            "powershell",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(repo_root / "scripts" / "tamper_demo.ps1"),
        ], audit_dir / "audit.jsonl"

    if action_id == "eval_all":
        if is_win:
            return [
                "powershell",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(repo_root / "eval" / "run_all.ps1"),
            ], audit_dir / "eval_run.jsonl"
        return ["bash", str(repo_root / "eval" / "run_all.sh")], audit_dir / "eval_run.jsonl"

    if action_id == "pytest":
        test_files = [
            "tests/a_engine_test.py",
            "tests/a_policy_test.py",
            "tests/b_audit.py",
            "tests/b_dashboard.py",
            "tests/b_policy_store.py",
            "tests/c_evaluation.py",
            "tests/c_policy.py",
            "tests/c_redteam.py",
            "tests/c_redteam_asr.py",
        ]
        return [sys.executable, "-m", "pytest", *test_files, "-q"], audit_dir / "audit.jsonl"

    if action_id == "live_gemma":
        if is_win:
            return [
                "powershell",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(repo_root / "eval" / "live_smoke.ps1"),
                "-Suite",
                suite,
                "-Repeat",
                str(rep),
            ], audit_dir / "live_smoke.jsonl"
        return [
            "bash",
            str(repo_root / "eval" / "live_smoke.sh"),
            suite,
            str(rep),
        ], audit_dir / "live_smoke.jsonl"

    if action_id == "live_model":
        prov = model_provider.strip().lower()
        if prov not in ("ollama", "openai"):
            raise ValueError(f"Unsupported live suite provider {model_provider!r}")
        mod = model_name.strip()
        if not _MODEL_NAME_RE.match(mod):
            raise ValueError("Invalid model name (use letters, digits, ., _, :, /, -)")
        return [
            sys.executable,
            str(repo_root / "eval" / "run_live_model.py"),
            "--provider",
            prov,
            "--model",
            mod,
            "--suite",
            suite,
            "--repeat",
            str(rep),
        ], audit_dir / "live_smoke.jsonl"

    raise ValueError(f"Unknown runner action_id {action_id!r}")


_BASE_HEADERS = {"User-Agent": "Zetru-ZeroTrust-SOC/1.0", "Accept": "application/json"}


def _http_json_request(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    payload: dict[str, Any] | None = None,
    method: str = "GET",
    timeout: float = 20.0,
) -> dict[str, Any]:
    hdrs = {**_BASE_HEADERS, **(headers or {})}
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    if body is not None and "Content-Type" not in hdrs:
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
    try:
        parsed = json.loads(raw)
    except ValueError as exc:
        preview = " ".join(raw.split())[:100]
        raise ValueError(f"Endpoint returned non-JSON data: {preview or '(empty)'}") from exc
    if not isinstance(parsed, dict):
        raise TypeError("Endpoint returned unexpected JSON structure.")
    return parsed


def validate_http_url(url: str) -> str:
    """Ensure optional LLM base URLs use http:// or https:// without whitespace."""
    cleaned = (url or "").strip().rstrip("/")
    if not cleaned:
        return ""
    if not cleaned.startswith(("http://", "https://")) or any(ch.isspace() for ch in cleaned):
        raise ValueError("Base URL must start with http:// or https://")
    return cleaned


def query_llm_assistant(
    question: str,
    forensic_context: str,
    *,
    provider: str = "ollama",
    model: str = "",
    api_key: str = "",
    base_url: str = "",
) -> str:
    """Query user-configured local model or cloud API using sanitized forensic audit evidence only."""
    prov = (provider or "ollama").strip().lower()
    mod = (model or "").strip()
    key = (api_key or "").strip()
    custom_url = validate_http_url(base_url)

    system_msg = (
        "You are a concise Zero Trust SOC Security Assistant for the Zetru MCP broker. "
        "Answer ONLY using the verified audit trail evidence provided. "
        "Cite exact seq numbers, agents, tools, decisions, signals, and policy IDs concisely."
    )
    user_msg = f"Question: {question}\n\nVerified Audit Evidence:\n{forensic_context}"

    if prov == "ollama":
        mod = mod or PINNED_GEMMA_MODEL
        host = (custom_url or os.environ.get("OLLAMA_HOST") or "http://127.0.0.1:11434").rstrip("/").removesuffix("/v1")
        payload = {"model": mod, "prompt": f"{system_msg}\n\n{user_msg}", "stream": False}
        req = urllib.request.Request(
            f"{host}/api/generate",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=60) as resp:
            return str(json.loads(resp.read().decode("utf-8")).get("response", "")).strip()

    if prov == "gemini":
        if not key:
            raise ValueError("Gemini API key is required.")
        mod = mod or "gemini-2.5-flash"
        if custom_url.endswith("/openai"):
            headers = {"Content-Type": "application/json", "Authorization": f"Bearer {key}"}
            payload = {
                "model": mod,
                "temperature": 0.1,
                "messages": [
                    {"role": "system", "content": system_msg},
                    {"role": "user", "content": user_msg},
                ],
            }
            req = urllib.request.Request(
                f"{custom_url}/chat/completions",
                data=json.dumps(payload).encode("utf-8"),
                headers=headers,
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=60) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                msg = ((data.get("choices") or [{}])[0]).get("message") or {}
                return str(msg.get("content", "")).strip()

        if not _MODEL_NAME_RE.match(mod) or "/" in mod or ":" in mod:
            raise ValueError("Invalid Gemini model name.")
        endpoint = f"https://generativelanguage.googleapis.com/v1beta/models/{mod}:generateContent"
        if custom_url:
            endpoint = f"{custom_url.rstrip('/')}/models/{mod}:generateContent"
        payload = {
            "system_instruction": {"parts": [{"text": system_msg}]},
            "contents": [{"parts": [{"text": user_msg}]}],
            "generationConfig": {"temperature": 0.1},
        }
        req = urllib.request.Request(
            endpoint,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "x-goog-api-key": key},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=60) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            parts = (((data.get("candidates") or [{}])[0]).get("content") or {}).get("parts") or []
            return "\n".join(str(p.get("text", "")) for p in parts if p.get("text")).strip()

    if prov == "anthropic":
        if not key:
            raise ValueError("Anthropic API key is required.")
        mod = mod or "claude-3-5-haiku-latest"
        host = custom_url or "https://api.anthropic.com"
        payload = {
            "model": mod,
            "max_tokens": 700,
            "system": system_msg,
            "messages": [{"role": "user", "content": user_msg}],
        }
        req = urllib.request.Request(
            f"{host}/v1/messages",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "x-api-key": key,
                "anthropic-version": "2023-06-01",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=60) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            content = data.get("content") or []
            return "\n".join(str(b.get("text", "")) for b in content if b.get("type") == "text").strip()

    if prov in ("openai", "openrouter", "custom"):
        mod = mod or ("openai/gpt-4o-mini" if prov == "openrouter" else "gpt-4o-mini")
        default_host = "https://openrouter.ai/api/v1" if prov == "openrouter" else "https://api.openai.com/v1"
        host = (custom_url or default_host).removesuffix("/chat/completions")
        if prov in ("openai", "openrouter") and not key:
            raise ValueError(f"{prov.title()} API key is required.")
        headers = {"Content-Type": "application/json"}
        if key:
            headers["Authorization"] = f"Bearer {key}"
        if prov == "openrouter":
            headers["HTTP-Referer"] = "http://127.0.0.1:8501"
            headers["X-Title"] = "Zetru ZeroTrust AI"
        payload = {
            "model": mod,
            "temperature": 0.1,
            "messages": [
                {"role": "system", "content": system_msg},
                {"role": "user", "content": user_msg},
            ],
        }
        data = _http_json_request(
            f"{host}/chat/completions",
            headers=headers,
            payload=payload,
            method="POST",
            timeout=60,
        )
        msg = ((data.get("choices") or [{}])[0]).get("message") or {}
        return str(msg.get("content", "")).strip()

    raise ValueError(f"Unsupported LLM provider {provider!r}")


def fetch_available_models(
    *,
    provider: str,
    api_key: str = "",
    base_url: str = "",
) -> list[dict[str, Any]]:
    """Auto-fetch available models from Ollama, OpenRouter, Gemini, OpenAI, Anthropic, or custom APIs."""
    prov = (provider or "ollama").strip().lower()
    key = (api_key or "").strip()
    custom_url = validate_http_url(base_url)

    if prov == "ollama":
        host = (custom_url or os.environ.get("OLLAMA_HOST") or "http://127.0.0.1:11434").rstrip("/").removesuffix("/v1")
        payload = _http_json_request(f"{host}/api/tags", timeout=6)
        return [
            {"id": str(m["name"]), "label": f"{m['name']} (Local)", "free": True, "tools": True}
            for m in (payload.get("models") or [])
            if m.get("name")
        ]

    if prov == "openrouter":
        host = (custom_url or "https://openrouter.ai/api/v1").removesuffix("/chat/completions")
        headers: dict[str, str] = {"HTTP-Referer": "http://127.0.0.1:8501", "X-Title": "Zetru ZeroTrust AI"}
        if key:
            headers["Authorization"] = f"Bearer {key}"
        payload = _http_json_request(f"{host}/models", headers=headers, timeout=15)
        rows: list[dict[str, Any]] = []
        for item in payload.get("data") or []:
            mid = str(item.get("id") or "")
            if not mid:
                continue
            pricing = item.get("pricing") if isinstance(item.get("pricing"), dict) else {}
            is_free = mid.endswith(":free") or (str(pricing.get("prompt", "")) == "0" and str(pricing.get("completion", "")) == "0")
            params = item.get("supported_parameters") or []
            has_tools = "tools" in params if isinstance(params, list) and params else True
            name = str(item.get("name") or mid)
            tag = " [free]" if is_free else ""
            rows.append({"id": mid, "label": f"{mid}{tag} — {name[:48]}", "free": is_free, "tools": has_tools})
        rows.sort(key=lambda r: (0 if (r["free"] and r["tools"]) else (1 if r["free"] else (2 if r["tools"] else 3)), r["id"]))
        return rows

    if prov == "gemini":
        if not key:
            raise ValueError("Enter a Gemini API key to list Google Gemini models.")
        payload = _http_json_request(
            "https://generativelanguage.googleapis.com/v1beta/models",
            headers={"x-goog-api-key": key},
            timeout=10,
        )
        out: list[dict[str, Any]] = []
        for item in payload.get("models") or []:
            methods = item.get("supportedGenerationMethods") or []
            if "generateContent" not in methods:
                continue
            mid = str(item.get("name") or "").removeprefix("models/")
            if mid:
                out.append({"id": mid, "label": str(item.get("displayName") or mid), "free": False, "tools": True})
        return out

    if prov == "anthropic":
        if not key:
            raise ValueError("Enter an Anthropic API key to list Claude models.")
        host = custom_url or "https://api.anthropic.com"
        payload = _http_json_request(
            f"{host}/v1/models",
            headers={"x-api-key": key, "anthropic-version": "2023-06-01"},
            timeout=10,
        )
        return [
            {"id": str(item["id"]), "label": str(item.get("display_name") or item["id"]), "free": False, "tools": True}
            for item in (payload.get("data") or [])
            if item.get("id")
        ]

    if prov in ("openai", "custom"):
        host = (custom_url or "https://api.openai.com/v1").removesuffix("/chat/completions")
        if prov == "openai" and not key:
            raise ValueError("Enter an OpenAI API key to list models.")
        headers = {}
        if key:
            headers["Authorization"] = f"Bearer {key}"
        payload = _http_json_request(f"{host}/models", headers=headers, timeout=10)
        items = payload.get("data") or []
        return sorted(
            [
                {"id": str(item["id"]), "label": str(item["id"]), "free": False, "tools": True}
                for item in items
                if item.get("id")
            ],
            key=lambda r: r["id"],
        )

    raise ValueError(f"Unsupported provider {provider!r}")


def query_ollama_summary(
    question: str,
    forensic_context: str,
    ollama_host: str = "http://127.0.0.1:11434",
    model: str = PINNED_GEMMA_MODEL,
) -> str:
    """Optionally ask local Ollama to summarize pre-sanitized forensic records."""
    return query_llm_assistant(
        question,
        forensic_context,
        provider="ollama",
        model=model,
        base_url=ollama_host,
    )

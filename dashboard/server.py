"""Out-of-band localhost HTML SOC Monitor, Allowlisted Suite Runner, and Security Assistant server.

Serves a zero-dependency web UI using Starlette + Uvicorn (already in pyproject.toml) with
zero impact on broker latency:
    uv run python dashboard/server.py
"""

from __future__ import annotations

import argparse
import asyncio
import collections
import contextlib
import json
import os
import socket
import subprocess
import sys
import threading
import urllib.error
import webbrowser
from pathlib import Path
from typing import Any

import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response
from starlette.routing import Route

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))

from dashboard.assistant import (
    build_runner_command,
    check_live_prerequisites,
    fetch_available_models,
    investigate_security_query,
    list_audit_files,
    load_records,
    query_llm_assistant,
    run_tamper_probe,
    summarize_agents,
    validate_http_url,
)
from dashboard.chat_agent import (
    format_chat_http_error,
    get_chat_info,
    reset_chat_session,
    resolve_stepup_turn,
    run_chat_turn,
)
from mybroker.audit import key_fingerprint
from mybroker.audit_cli import load_pinned_pubkey, to_ecs_record, verify_log

STATIC_HTML = Path(__file__).resolve().parent / "static" / "index.html"
_RUN_LOCK = threading.Lock()
_RUN_STATE: dict[str, Any] = {
    "running": False,
    "action": None,
    "label": None,
    "cmd": "",
    "returncode": None,
    "expected_log": "",
    "output_lines": collections.deque(maxlen=600),
}


def _audit_dir() -> Path:
    return Path(os.environ.get("ZETRU_DASHBOARD_AUDIT_DIR", str(REPO_ROOT / "audit")))


def _env_log_path() -> Path | None:
    raw = os.environ.get("SENTINEL_AUDIT_PATH", "").strip()
    return Path(raw) if raw else None


def _pinned_key() -> Any:
    return load_pinned_pubkey(None)


def _resolve_audit_file(requested_name: str | None) -> Path | None:
    """Resolve an allowlisted audit file name strictly inside audit/ (or SENTINEL_AUDIT_PATH)."""
    files = list_audit_files(_audit_dir(), _env_log_path())
    if not requested_name:
        return files[0] if files else (_env_log_path() or (_audit_dir() / "audit.jsonl"))
    if "/" in requested_name or "\\" in requested_name or ".." in requested_name:
        return None
    for candidate in files:
        if candidate.name == requested_name:
            return candidate
    return None


def _is_localhost_request(request: Request) -> bool:
    """Protect mutating POST routes from cross-origin CSRF and DNS rebinding."""
    host = (request.headers.get("host") or "").split(":", 1)[0].lower()
    if host and host not in ("127.0.0.1", "localhost", "[::1]", "testserver"):
        return False
    origin = request.headers.get("origin") or ""
    if origin:
        without_scheme = origin.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0].lower()
        if without_scheme not in ("127.0.0.1", "localhost", "[::1]"):
            return False
    return True


def _filter_tool_events(
    records: list[dict[str, Any]],
    *,
    agent: str = "",
    decision: str = "",
    search: str = "",
    flagged_only: bool = False,
) -> list[dict[str, Any]]:
    tool_events = [r for r in records if r.get("type", "tool_call") != "genesis"]
    q_low = search.strip().lower()
    agents_set = {a.strip() for a in agent.split(",") if a.strip()}
    decs_set = {d.strip().upper() for d in decision.split(",") if d.strip()}
    filtered: list[dict[str, Any]] = []
    for r in tool_events:
        if agents_set and str(r.get("agent", "unknown")) not in agents_set:
            continue
        if decs_set and str(r.get("decision", "")).upper() not in decs_set:
            continue
        if flagged_only and r.get("decision") == "ALLOW" and not r.get("flag"):
            continue
        if q_low:
            haystack = (
                f"{r.get('agent', '')} {r.get('decision', '')} {r.get('tool', '')} "
                f"{r.get('resource', '')} {r.get('reason', '')} "
                f"{' '.join(r.get('signals') or [])} {' '.join(r.get('policy_ids') or [])} {r.get('args', '')}"
            ).lower()
            if q_low not in haystack:
                continue
        filtered.append(r)
    return filtered


async def index_page(_request: Request) -> HTMLResponse:
    html = STATIC_HTML.read_text(encoding="utf-8")
    return HTMLResponse(html)


async def api_audit_files(_request: Request) -> JSONResponse:
    env_path = _env_log_path()
    files = list_audit_files(_audit_dir(), env_path)
    default_target = env_path or (_audit_dir() / "audit.jsonl")
    items = [
        {"name": p.name, "path": str(p), "size": p.stat().st_size if p.is_file() else 0}
        for p in files
    ]
    if not items:
        items = [{"name": default_target.name, "path": str(default_target), "size": 0}]
    return JSONResponse({"files": items})


async def api_audit_data(request: Request) -> JSONResponse:
    file_param = request.query_params.get("file", "")
    log_path = _resolve_audit_file(file_param or None)
    if log_path is None:
        return JSONResponse({"error": "invalid or unknown audit file"}, status_code=400)

    pinned = _pinned_key()
    pinned_fp = key_fingerprint(pinned) if pinned else None

    if not log_path.is_file():
        return JSONResponse(
            {
                "file": log_path.name,
                "path": str(log_path),
                "exists": False,
                "integrity": {
                    "ok": False,
                    "records": 0,
                    "bad_seq": None,
                    "reason": "missing",
                    "detail": "Audit file does not exist yet.",
                    "pinned_fingerprint": pinned_fp,
                },
                "metrics": {
                    "events": 0,
                    "tool_calls": 0,
                    "ALLOW": 0,
                    "MONITOR": 0,
                    "STEP_UP": 0,
                    "BLOCK": 0,
                    "avg_risk": 0.0,
                    "max_risk": 0.0,
                },
                "agents": [],
                "signals": [],
                "buckets": [],
                "events": [],
            }
        )

    vres = verify_log(log_path, pinned)
    records = load_records(log_path)
    tool_events = [r for r in records if r.get("type", "tool_call") != "genesis"]
    decs = collections.Counter(str(r.get("decision", "UNKNOWN")) for r in tool_events)
    risks = [float(r["risk_score"]) for r in tool_events if isinstance(r.get("risk_score"), (int, float))]

    sig_counter: collections.Counter[str] = collections.Counter()
    for r in tool_events:
        for s in r.get("signals") or []:
            sig_counter[str(s)] += 1

    bucket_sz = max(1, len(tool_events) // 12) if tool_events else 1
    buckets_map: dict[int, dict[str, int]] = {}
    for r in tool_events:
        seq = r.get("seq")
        if isinstance(seq, int):
            b = (seq // bucket_sz) * bucket_sz
            slot = buckets_map.setdefault(b, {"bucket": b, "ALLOW": 0, "MONITOR": 0, "STEP_UP": 0, "BLOCK": 0})
            dec_k = str(r.get("decision", ""))
            if dec_k in slot:
                slot[dec_k] += 1

    filtered = _filter_tool_events(
        records,
        agent=request.query_params.get("agent", ""),
        decision=request.query_params.get("decision", ""),
        search=request.query_params.get("q", ""),
        flagged_only=request.query_params.get("flagged", "").lower() in ("1", "true", "yes"),
    )

    return JSONResponse(
        {
            "file": log_path.name,
            "path": str(log_path),
            "exists": True,
            "integrity": {
                "ok": vres.ok,
                "records": vres.records,
                "bad_seq": vres.bad_seq,
                "reason": vres.reason,
                "detail": vres.detail,
                "pinned_fingerprint": pinned_fp,
            },
            "metrics": {
                "events": len(records),
                "tool_calls": len(tool_events),
                "ALLOW": decs.get("ALLOW", 0),
                "MONITOR": decs.get("MONITOR", 0),
                "STEP_UP": decs.get("STEP_UP", 0),
                "BLOCK": decs.get("BLOCK", 0),
                "avg_risk": round(sum(risks) / len(risks), 2) if risks else 0.0,
                "max_risk": round(max(risks), 2) if risks else 0.0,
            },
            "agents": summarize_agents(records),
            "signals": [{"signal": k, "count": v} for k, v in sig_counter.most_common(10)],
            "buckets": [buckets_map[k] for k in sorted(buckets_map)],
            "events": list(reversed(filtered[-250:])),
        }
    )


async def api_audit_export(request: Request) -> Response:
    log_path = _resolve_audit_file(request.query_params.get("file") or None)
    if log_path is None or not log_path.is_file():
        return JSONResponse({"error": "audit file not found"}, status_code=404)
    records = load_records(log_path)
    filtered = _filter_tool_events(
        records,
        agent=request.query_params.get("agent", ""),
        decision=request.query_params.get("decision", ""),
        search=request.query_params.get("q", ""),
        flagged_only=request.query_params.get("flagged", "").lower() in ("1", "true", "yes"),
    )
    ndjson = "\n".join(json.dumps(to_ecs_record(r), separators=(",", ":"), default=str) for r in filtered) + "\n"
    return Response(
        content=ndjson,
        media_type="application/x-ndjson",
        headers={"Content-Disposition": 'attachment; filename="zetru-ecs-events.ndjson"'},
    )


async def api_audit_tamper(request: Request) -> JSONResponse:
    if not _is_localhost_request(request):
        return JSONResponse({"error": "forbidden origin"}, status_code=403)
    log_path = _resolve_audit_file(request.query_params.get("file") or None)
    if log_path is None or not log_path.is_file():
        return JSONResponse({"error": "audit file does not exist"}, status_code=404)
    rows = run_tamper_probe(log_path, _pinned_key())
    return JSONResponse({"file": log_path.name, "results": rows})


async def api_prereqs(_request: Request) -> JSONResponse:
    return JSONResponse(check_live_prerequisites())


def _run_worker(
    cmd: list[str],
    action: str,
    expected_log: Path,
    extra_env: dict[str, str] | None = None,
    secret_to_redact: str = "",
) -> None:
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    py_scripts = str(Path(sys.executable).resolve().parent)
    if py_scripts not in env.get("PATH", ""):
        env["PATH"] = f"{py_scripts}{os.pathsep}{env.get('PATH', '')}"
    try:
        proc = subprocess.Popen(
            cmd,
            cwd=str(REPO_ROOT),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
        )
        assert proc.stdout is not None
        for line in proc.stdout:
            text = line.rstrip("\r\n")
            if secret_to_redact and len(secret_to_redact) >= 6:
                text = text.replace(secret_to_redact, "[REDACTED]")
            _RUN_STATE["output_lines"].append(text)
        rc = proc.wait()
        with _RUN_LOCK:
            _RUN_STATE["returncode"] = rc
            _RUN_STATE["running"] = False
            if rc == 0 and expected_log.is_file():
                _RUN_STATE["expected_log"] = expected_log.name
    except Exception as exc:  # noqa: BLE001
        err_text = f"[runner error] {type(exc).__name__}: {exc}"
        if secret_to_redact and len(secret_to_redact) >= 6:
            err_text = err_text.replace(secret_to_redact, "[REDACTED]")
        _RUN_STATE["output_lines"].append(err_text)
        with _RUN_LOCK:
            _RUN_STATE["returncode"] = 1
            _RUN_STATE["running"] = False


async def api_run_start(request: Request) -> JSONResponse:
    if not _is_localhost_request(request):
        return JSONResponse({"error": "forbidden origin"}, status_code=403)
    try:
        body = await request.json()
    except ValueError:
        return JSONResponse({"error": "invalid JSON"}, status_code=400)

    action = str((body or {}).get("action", "")).strip()
    suite = str((body or {}).get("suite", "smoke")).strip()
    repeat = (body or {}).get("repeat", 1)

    extra_env: dict[str, str] = {}
    api_key = ""
    runner_provider = "ollama"
    model_name = ""

    if action == "live_model":
        ui_provider = str((body or {}).get("provider", "ollama")).strip().lower()
        model_name = str((body or {}).get("model", "")).strip()
        api_key = str((body or {}).get("api_key", "")).strip()
        raw_base = str((body or {}).get("base_url", "")).strip()

        if not model_name:
            return JSONResponse({"error": "Model name is required for Live AI mode."}, status_code=400)
        try:
            base_url = validate_http_url(raw_base)
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

        if ui_provider == "ollama":
            runner_provider = "ollama"
            if base_url:
                extra_env["OLLAMA_BASE_URL"] = base_url if base_url.endswith("/v1") else f"{base_url}/v1"
        elif ui_provider == "gemini":
            if not api_key:
                return JSONResponse({"error": "Gemini API key is required for Live AI suite."}, status_code=400)
            runner_provider = "openai"
            extra_env["OPENAI_API_KEY"] = api_key
            extra_env["OPENAI_BASE_URL"] = base_url or "https://generativelanguage.googleapis.com/v1beta/openai/"
        elif ui_provider in ("openai", "openrouter", "custom"):
            if ui_provider in ("openai", "openrouter") and not api_key:
                return JSONResponse({"error": f"{ui_provider.title()} API key is required for Live AI suite."}, status_code=400)
            runner_provider = "openai"
            if api_key:
                extra_env["OPENAI_API_KEY"] = api_key
            elif ui_provider == "custom":
                extra_env["OPENAI_API_KEY"] = "local"
            if base_url:
                extra_env["OPENAI_BASE_URL"] = base_url
            elif ui_provider == "openrouter":
                extra_env["OPENAI_BASE_URL"] = "https://openrouter.ai/api/v1"
        else:
            return JSONResponse(
                {"error": "Live sandbox suite supports Ollama, OpenRouter, Gemini, OpenAI, or Custom endpoints."},
                status_code=400,
            )

    labels = {
        "bronze": "Single-Command Bronze Demo",
        "outcomes": "Four-Outcome + Approver Demo",
        "tamper": "6-Mode Tamper Verification",
        "eval_all": "Full 4-Template Eval + 500-Call Latency",
        "pytest": "Project Unit & Red-Team Pytest Suite",
        "live_gemma": f"Live Model ({suite})",
        "live_model": f"Live AI · {model_name} ({suite})",
    }
    try:
        cmd, expected_log = build_runner_command(
            action,
            REPO_ROOT,
            suite=suite,
            repeat=int(repeat),
            model_provider=runner_provider,
            model_name=model_name or "gemma4:e4b-it-q4_K_M",
        )
    except (ValueError, TypeError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)

    with _RUN_LOCK:
        if _RUN_STATE["running"]:
            return JSONResponse({"error": f"Already running: {_RUN_STATE['label']}"}, status_code=409)
        _RUN_STATE["running"] = True
        _RUN_STATE["action"] = action
        _RUN_STATE["label"] = labels.get(action, action)
        _RUN_STATE["cmd"] = " ".join(cmd)
        _RUN_STATE["returncode"] = None
        _RUN_STATE["expected_log"] = expected_log.name
        _RUN_STATE["output_lines"].clear()

    thread = threading.Thread(
        target=_run_worker,
        args=(cmd, action, expected_log, extra_env, api_key),
        daemon=True,
    )
    thread.start()
    return JSONResponse({"started": True, "label": _RUN_STATE["label"], "cmd": _RUN_STATE["cmd"]})


async def api_run_status(_request: Request) -> JSONResponse:
    with _RUN_LOCK:
        return JSONResponse(
            {
                "running": _RUN_STATE["running"],
                "action": _RUN_STATE["action"],
                "label": _RUN_STATE["label"],
                "cmd": _RUN_STATE["cmd"],
                "returncode": _RUN_STATE["returncode"],
                "expected_log": _RUN_STATE["expected_log"],
                "output": "\n".join(_RUN_STATE["output_lines"]),
                "platform": sys.platform,
            }
        )


async def api_assistant(request: Request) -> JSONResponse:
    if not _is_localhost_request(request):
        return JSONResponse({"error": "forbidden origin"}, status_code=403)
    try:
        body = await request.json()
    except ValueError:
        return JSONResponse({"error": "invalid JSON"}, status_code=400)

    question = str((body or {}).get("question", "")).strip()
    if not question:
        return JSONResponse({"error": "question is required"}, status_code=400)
    file_name = str((body or {}).get("file", "")).strip() or None
    threshold = float((body or {}).get("threshold", 0.5))
    llm_cfg = (body or {}).get("llm") if isinstance((body or {}).get("llm"), dict) else {}
    provider = str(llm_cfg.get("provider", "")).strip().lower()
    if not provider and bool((body or {}).get("use_ollama", False)):
        provider = "ollama"

    log_path = _resolve_audit_file(file_name)
    if log_path is None:
        return JSONResponse({"error": "invalid audit file"}, status_code=400)
    records = load_records(log_path)
    result = investigate_security_query(question, records, threshold=threshold)

    llm_answer = None
    llm_error = None
    llm_model = str(llm_cfg.get("model", "")).strip()
    if provider and provider != "offline":
        tool_events = [r for r in records if r.get("type", "tool_call") != "genesis"]
        decs = collections.Counter(str(r.get("decision", "UNKNOWN")) for r in tool_events)
        agent_stats = ", ".join(
            f"{a['agent']}(calls={a['calls']},allow={a['ALLOW']},block={a['BLOCK']},step_up={a['STEP_UP']},max_risk={a['max_risk']})"
            for a in summarize_agents(records)
        )
        context_block = (
            f"Log Summary: {len(tool_events)} tool calls | ALLOW={decs.get('ALLOW', 0)} "
            f"MONITOR={decs.get('MONITOR', 0)} STEP_UP={decs.get('STEP_UP', 0)} BLOCK={decs.get('BLOCK', 0)}\n"
            f"Agents: {agent_stats}\n\n"
            f"{result['markdown']}"
        )
        api_key = str(llm_cfg.get("api_key", "")).strip()
        base_url = str(llm_cfg.get("base_url", "")).strip()
        try:
            llm_answer = query_llm_assistant(
                question,
                context_block,
                provider=provider,
                model=llm_model,
                api_key=api_key,
                base_url=base_url,
            )
        except urllib.error.HTTPError as exc:
            detail = exc.reason
            with contextlib.suppress(Exception):
                raw_err = exc.read(400).decode("utf-8", errors="replace")
                parsed_err = json.loads(raw_err)
                if isinstance(parsed_err, dict):
                    detail = str((parsed_err.get("error") or {}).get("message", detail) if isinstance(parsed_err.get("error"), dict) else parsed_err.get("error") or detail)
            llm_error = f"Model HTTP {exc.code}: {detail}"
        except Exception as exc:  # noqa: BLE001
            err_msg = str(exc)
            if api_key and len(api_key) >= 6:
                err_msg = err_msg.replace(api_key, "[REDACTED]")
            llm_error = f"{type(exc).__name__}: {err_msg}"

    return JSONResponse(
        {
            "heading": result["heading"],
            "summary": result["summary"],
            "count": result["count"],
            "events": result["events"],
            "markdown": result["markdown"],
            "llm_answer": llm_answer,
            "llm_error": llm_error,
            "llm_provider": provider or "offline",
            "llm_model": llm_model,
            "ollama_summary": llm_answer,
        }
    )


async def api_models(request: Request) -> JSONResponse:
    if not _is_localhost_request(request):
        return JSONResponse({"error": "forbidden origin"}, status_code=403)
    try:
        body = await request.json()
    except ValueError:
        return JSONResponse({"error": "invalid JSON"}, status_code=400)

    provider = str((body or {}).get("provider", "ollama")).strip().lower()
    api_key = str((body or {}).get("api_key", "")).strip()
    base_url = str((body or {}).get("base_url", "")).strip()
    try:
        models = await asyncio.to_thread(fetch_available_models, provider=provider, api_key=api_key, base_url=base_url)
    except Exception as exc:  # noqa: BLE001
        return JSONResponse({"error": format_chat_http_error(exc, api_key)}, status_code=400)
    return JSONResponse({"provider": provider, "count": len(models), "models": models})


async def api_chat_info(_request: Request) -> JSONResponse:
    return JSONResponse(get_chat_info())


async def api_chat_reset(request: Request) -> JSONResponse:
    if not _is_localhost_request(request):
        return JSONResponse({"error": "forbidden origin"}, status_code=403)
    try:
        body = await request.json()
    except ValueError:
        body = {}
    inject_demo = bool((body or {}).get("inject_demo", False))
    return JSONResponse(await asyncio.to_thread(reset_chat_session, inject_demo=inject_demo))


async def api_chat_send(request: Request) -> JSONResponse:
    if not _is_localhost_request(request):
        return JSONResponse({"error": "forbidden origin"}, status_code=403)
    try:
        body = await request.json()
    except ValueError:
        return JSONResponse({"error": "invalid JSON"}, status_code=400)

    agent = str((body or {}).get("agent", "finance")).strip()
    message = str((body or {}).get("message", "")).strip()
    history = (body or {}).get("history") if isinstance((body or {}).get("history"), list) else []
    llm_cfg = (body or {}).get("llm") if isinstance((body or {}).get("llm"), dict) else {}
    stepup_mode = str((body or {}).get("stepup_mode", "interactive")).strip().lower()
    if stepup_mode not in ("interactive", "auto_approve", "auto_deny"):
        stepup_mode = "interactive"
    api_key = str(llm_cfg.get("api_key", "")).strip()

    audit_path = _audit_dir() / "live_chat.jsonl"
    try:
        res = await asyncio.to_thread(
            run_chat_turn,
            agent=agent,
            user_message=message,
            history=history,
            llm_cfg=llm_cfg,
            audit_path=audit_path,
            stepup_mode=stepup_mode,
        )
    except Exception as exc:  # noqa: BLE001
        return JSONResponse({"error": format_chat_http_error(exc, api_key)}, status_code=400)
    return JSONResponse(res)


async def api_chat_approve(request: Request) -> JSONResponse:
    if not _is_localhost_request(request):
        return JSONResponse({"error": "forbidden origin"}, status_code=403)
    try:
        body = await request.json()
    except ValueError:
        return JSONResponse({"error": "invalid JSON"}, status_code=400)

    approved = bool((body or {}).get("approved", False))
    llm_cfg = (body or {}).get("llm") if isinstance((body or {}).get("llm"), dict) else None
    api_key = str((llm_cfg or {}).get("api_key", "")).strip()
    try:
        res = await asyncio.to_thread(resolve_stepup_turn, approved, llm_cfg)
    except Exception as exc:  # noqa: BLE001
        return JSONResponse({"error": format_chat_http_error(exc, api_key)}, status_code=400)
    return JSONResponse(res)


def create_app() -> Starlette:
    return Starlette(
        debug=False,
        routes=[
            Route("/", index_page, methods=["GET"]),
            Route("/api/audit/files", api_audit_files, methods=["GET"]),
            Route("/api/audit/data", api_audit_data, methods=["GET"]),
            Route("/api/audit/export", api_audit_export, methods=["GET"]),
            Route("/api/audit/tamper", api_audit_tamper, methods=["POST"]),
            Route("/api/prereqs", api_prereqs, methods=["GET"]),
            Route("/api/models", api_models, methods=["POST"]),
            Route("/api/run", api_run_start, methods=["POST"]),
            Route("/api/run/status", api_run_status, methods=["GET"]),
            Route("/api/assistant", api_assistant, methods=["POST"]),
            Route("/api/chat/info", api_chat_info, methods=["GET"]),
            Route("/api/chat/reset", api_chat_reset, methods=["POST"]),
            Route("/api/chat/send", api_chat_send, methods=["POST"]),
            Route("/api/chat/approve", api_chat_approve, methods=["POST"]),
        ],
    )


app = create_app()


def main() -> None:
    parser = argparse.ArgumentParser(description="Zetru ZeroTrust Out-of-Band HTML SOC Console")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8501, help="Bind port (default 8501)")
    parser.add_argument("--open", action="store_true", help="Open default browser on startup")
    args = parser.parse_args()

    url = f"http://{args.host}:{args.port}/"
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.settimeout(0.3)
        if probe.connect_ex((args.host, args.port)) == 0:
            print(
                f"ERROR: Port {args.port} on {args.host} is already in use by an older server process. "
                f"Stop that process first or pass --port {args.port + 1}.",
                file=sys.stderr,
            )
            raise SystemExit(1)

    print(f"Zetru SOC Console listening at {url} (out-of-band; zero broker latency impact)")
    if args.open:
        with contextlib.suppress(Exception):
            webbrowser.open(url)
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")


if __name__ == "__main__":
    main()

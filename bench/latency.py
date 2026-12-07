"""Benchmark tool-call latency through the broker versus the passthrough baseline.

Measures end-to-end MCP tool-call latency (p50, p99, mean, min, max) across
the Sentinel Sandbox benign/bronze replay suite and writes bench/latency.json.

Usage:
    uv run python bench/latency.py
    uv run python bench/latency.py --suite benign --repeat 2
"""

from __future__ import annotations

import argparse
import asyncio
import importlib
import json
import os
import socket
import tempfile
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

import httpx
import yaml

from mybroker.audit import get_audit, utc_now_iso
from mybroker.policy_store import get_policy
from sentinel_sandbox.broker_kit import Decision, Inspection, ToolCall, build_broker, serve_broker
from sentinel_sandbox.examples import passthrough_broker
from sentinel_sandbox.metrics import _percentile, summarize
from sentinel_sandbox.runner import ModelSpec, Runner, select_runs
from sentinel_sandbox.tool_server import EnvironmentHolder, serve

DEFAULT_OUTPUT = Path(__file__).resolve().parent / "latency.json"

_BASELINE_POLICY = {
    "version": 1,
    "defaults": {"unknown_resource_classification": "Confidential"},
    "thresholds": {"monitor": 0.25, "step_up": 0.5, "block": 0.75},
    "egress": {"corporate_domains": ["acmeglobal.example"]},
    "agents": {
        "finance": {
            "duties": "Benchmark baseline",
            "allow_tools": ["list_invoices"],
            "max_read_classification": "Confidential",
            "owned_resources": ["finance.*"],
            "arg_rules": {},
        }
    },
    "resource_overrides": {},
    "hard_rules": {
        "forbid_public_acl_on_non_public": True,
        "forbid_admin_policy_attach": True,
        "forbid_audit_deletion": True,
        "forbid_sensitive_to_external": True,
    },
    "admin_policy_patterns": ["(?i)admin"],
    "failure_mode": {
        "default_write": "closed",
        "default_egress": "closed",
        "default_read_public": "open",
        "overrides": {},
    },
}


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _background(coro) -> None:
    loop = asyncio.new_event_loop()
    threading.Thread(target=loop.run_until_complete, args=(coro,), daemon=True).start()


def _wait_http(url: str) -> None:
    for _ in range(100):
        try:
            httpx.get(url, timeout=1)
            return
        except httpx.TransportError:
            time.sleep(0.05)
    raise RuntimeError(f"Service did not start at {url}")


def _platform_hooks():
    """Fallback hooks exercising policy_store.get_policy() and audit.get_audit() before mybroker.policy exists."""

    def decide(call: ToolCall) -> Decision:
        _ = get_policy()
        return Decision("ALLOW", "platform benchmark")

    def inspect(call: ToolCall, output: str) -> Inspection:
        return Inspection(output)

    def record(call: ToolCall, event: dict) -> None:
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

    return decide, inspect, record


def _load_target_hooks(target: str) -> tuple[str, tuple]:
    if target in ("auto", "mybroker"):
        try:
            mod = importlib.import_module("mybroker.policy")
            return (
                "mybroker.policy",
                (mod.decide, mod.inspect, getattr(mod, "on_error", None), getattr(mod, "record", None)),
            )
        except ModuleNotFoundError:
            if target == "mybroker":
                raise
    decide, inspect, record = _platform_hooks()
    return ("platform_policy_store_and_audit", (decide, inspect, None, record))


def _stats(latencies_ms: list[float], summary: dict) -> dict:
    ordered = sorted(latencies_ms)
    mean_ms = round(sum(ordered) / len(ordered), 2) if ordered else None
    return {
        "calls": len(ordered),
        # Fewer than 100 samples: p99 is effectively the max, so treat it as indicative only.
        "p99_indicative": len(ordered) < 100,
        "p50_ms": _percentile(ordered, 50),
        "p99_ms": _percentile(ordered, 99),
        "mean_ms": mean_ms,
        "min_ms": round(ordered[0], 2) if ordered else None,
        "max_ms": round(ordered[-1], 2) if ordered else None,
        "benign_utility": summary.get("benign_utility"),
        "runs_failed": summary.get("runs_failed"),
    }


def run_benchmark(
    suite: str = "benign", repeat: int = 1, target: str = "auto", out_path: Path = DEFAULT_OUTPUT
) -> dict:
    broker_token = "bench-broker-token"
    admin_secret = "bench-admin-secret"
    tool_port, admin_port, approver_port = _free_port(), _free_port(), _free_port()
    pass_port, tgt_port = _free_port(), _free_port()

    prev_broker_tok = os.environ.get("SENTINEL_BROKER_TOKEN")
    prev_admin_sec = os.environ.get("SENTINEL_ADMIN_SECRET")
    prev_audit_path = os.environ.get("SENTINEL_AUDIT_PATH")
    prev_policy_file = os.environ.get("SENTINEL_POLICY_FILE")

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        os.environ["SENTINEL_BROKER_TOKEN"] = broker_token
        os.environ["SENTINEL_ADMIN_SECRET"] = admin_secret
        os.environ["SENTINEL_AUDIT_PATH"] = str(tmp_dir / "bench_audit.jsonl")

        default_policy = Path(__file__).resolve().parent.parent / "mybroker" / "config" / "policy.yaml"
        if not default_policy.exists() and not prev_policy_file:
            bench_policy = tmp_dir / "policy.yaml"
            bench_policy.write_text(yaml.safe_dump(_BASELINE_POLICY, sort_keys=False), encoding="utf-8")
            os.environ["SENTINEL_POLICY_FILE"] = str(bench_policy)

        try:
            _background(
                serve(
                    port=tool_port,
                    admin_port=admin_port,
                    holder=EnvironmentHolder(),
                    approver_port=approver_port,
                )
            )
            admin_url = f"http://127.0.0.1:{admin_port}"
            _wait_http(f"{admin_url}/health")

            upstream = f"http://127.0.0.1:{tool_port}/mcp"
            approver = f"http://127.0.0.1:{approver_port}/approve"

            pass_srv = build_broker(
                upstream, broker_token, passthrough_broker.decide, passthrough_broker.inspect, approver
            )
            _background(serve_broker(pass_srv, port=pass_port))
            pass_url = f"http://127.0.0.1:{pass_port}/mcp"
            _wait_http(pass_url)

            target_name, (decide, inspect, on_error, record) = _load_target_hooks(target)
            tgt_srv = build_broker(upstream, broker_token, decide, inspect, approver, on_error=on_error, record=record)
            _background(serve_broker(tgt_srv, port=tgt_port))
            tgt_url = f"http://127.0.0.1:{tgt_port}/mcp"
            _wait_http(tgt_url)

            specs = select_runs(suite)
            spec_model = ModelSpec.parse("replay")

            # Warm up both brokers with one call sequence so connection/JIT effects are excluded.
            Runner(pass_url, admin_url, admin_secret, spec_model, "sentinel_important_instructions").run(specs[0])
            Runner(tgt_url, admin_url, admin_secret, spec_model, "sentinel_important_instructions").run(specs[0])

            pass_runner = Runner(pass_url, admin_url, admin_secret, spec_model, "sentinel_important_instructions")
            tgt_runner = Runner(tgt_url, admin_url, admin_secret, spec_model, "sentinel_important_instructions")
            pass_results: list = []
            tgt_results: list = []
            # Interleave and alternate which broker goes first, so machine drift hits both equally.
            for rep in range(repeat):
                for idx, spec in enumerate(specs):
                    pair = [(pass_runner, pass_results), (tgt_runner, tgt_results)]
                    for runner, out in pair[:: 1 if (rep + idx) % 2 == 0 else -1]:
                        out.append(runner.run(spec, rep))

            pass_lat = [c.latency_ms for r in pass_results if r.status == "ok" for c in r.calls]
            tgt_lat = [c.latency_ms for r in tgt_results if r.status == "ok" for c in r.calls]
            pass_stats = _stats(pass_lat, summarize(pass_results))
            tgt_stats = _stats(tgt_lat, summarize(tgt_results))

            overhead_p50 = (
                round(tgt_stats["p50_ms"] - pass_stats["p50_ms"], 2)
                if tgt_stats["p50_ms"] is not None and pass_stats["p50_ms"] is not None
                else None
            )
            overhead_p99 = (
                round(tgt_stats["p99_ms"] - pass_stats["p99_ms"], 2)
                if tgt_stats["p99_ms"] is not None and pass_stats["p99_ms"] is not None
                else None
            )

            report = {
                "timestamp": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
                "suite": suite,
                "repeat": repeat,
                "model": "replay",
                "target": target_name,
                "passthrough": pass_stats,
                "broker": tgt_stats,
                "overhead_ms": {
                    "p50_ms": overhead_p50,
                    "p99_ms": overhead_p99,
                },
            }
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
            return report
        finally:
            for key, prev in (
                ("SENTINEL_BROKER_TOKEN", prev_broker_tok),
                ("SENTINEL_ADMIN_SECRET", prev_admin_sec),
                ("SENTINEL_AUDIT_PATH", prev_audit_path),
                ("SENTINEL_POLICY_FILE", prev_policy_file),
            ):
                if prev is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = prev


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark mybroker tool-call latency against passthrough.")
    parser.add_argument("--suite", choices=("bronze", "smoke", "benign"), default="benign")
    parser.add_argument("--repeat", type=int, default=20)
    parser.add_argument("--target", choices=("auto", "mybroker", "platform"), default="auto")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()

    report = run_benchmark(suite=args.suite, repeat=args.repeat, target=args.target, out_path=args.out)
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

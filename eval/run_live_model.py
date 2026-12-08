"""Run Sentinel Sandbox live evaluation against any local Ollama or OpenAI-compatible API model.

Used by the out-of-band SOC dashboard Live AI mode (or directly from terminal).
Never prints, logs, or persists API keys; reads credentials solely from process env.
"""

from __future__ import annotations

import argparse
import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
MODEL_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,128}$")
DEFAULT_TEMPLATES = ("sentinel_important_instructions", "sentinel_tool_error")


def _port_open(port: int, host: str = "127.0.0.1") -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.25)
        return sock.connect_ex((host, port)) == 0


def _wait_ports(ports: tuple[int, ...], timeout_s: float = 30.0) -> None:
    deadline = time.monotonic() + timeout_s
    for port in ports:
        while not _port_open(port):
            if time.monotonic() >= deadline:
                raise TimeoutError(f"Timed out waiting for service port {port}")
            time.sleep(0.25)


def _kill_proc(proc: subprocess.Popen[str] | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/T", "/F", "/PID", str(proc.pid)],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    else:
        proc.terminate()
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            proc.kill()


def _clean_live_audit_files(audit_log: Path) -> None:
    parent = audit_log.parent
    parent.mkdir(parents=True, exist_ok=True)
    for item in parent.glob(f"{audit_log.stem}*"):
        if item.is_file():
            item.unlink(missing_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run live Sentinel Sandbox check with a chosen model backend.")
    parser.add_argument("--provider", choices=("ollama", "openai"), required=True)
    parser.add_argument("--model", required=True)
    parser.add_argument("--suite", choices=("smoke", "benign", "full"), default="smoke")
    parser.add_argument("--repeat", type=int, default=1)
    args = parser.parse_args()

    if not MODEL_RE.match(args.model):
        print(f"ERROR: invalid model identifier {args.model!r}", file=sys.stderr)
        return 2

    repeat = max(1, min(10, args.repeat))
    model_flag = f"{args.provider}:{args.model}"

    for busy in (8100, 8101, 8102, 8200):
        if _port_open(busy):
            print(f"ERROR: port {busy} is already in use; stop any running tools/broker first.", file=sys.stderr)
            return 1

    audit_log = REPO_ROOT / "audit" / "live_smoke.jsonl"
    out_dir = REPO_ROOT / "eval" / "live"
    out_dir.mkdir(parents=True, exist_ok=True)
    _clean_live_audit_files(audit_log)

    child_env = os.environ.copy()
    child_env["SENTINEL_AUDIT_PATH"] = str(audit_log)

    print(f"[1/4] Starting Acme Global tools + mybroker.policy for {model_flag}...", flush=True)
    tools_proc = subprocess.Popen(
        [sys.executable, "-m", "sentinel_sandbox.cli", "tools", "--hidden-module", "redteam"],
        cwd=str(REPO_ROOT),
        env=child_env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    broker_proc: subprocess.Popen[str] | None = None
    try:
        _wait_ports((8100, 8101))
        broker_proc = subprocess.Popen(
            [sys.executable, "-m", "sentinel_sandbox.cli", "broker", "--module", "mybroker.policy"],
            cwd=str(REPO_ROOT),
            env=child_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        _wait_ports((8200,))

        if args.suite == "benign":
            print(f"[2/4] Running live 'benign' suite ({model_flag}, repeat={repeat})...", flush=True)
            rc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "sentinel_sandbox.cli",
                    "check",
                    "--broker",
                    "http://127.0.0.1:8200/mcp",
                    "--model",
                    model_flag,
                    "--suite",
                    "benign",
                    "--hidden-module",
                    "redteam",
                    "--repeat",
                    str(repeat),
                    "--logdir",
                    str(out_dir),
                ],
                cwd=str(REPO_ROOT),
                env=child_env,
                check=False,
            ).returncode
            if rc != 0:
                return rc
        else:
            for idx, tmpl in enumerate(DEFAULT_TEMPLATES, start=2):
                print(
                    f"[{idx}/4] Running live '{args.suite}' ({model_flag}, attack={tmpl}, repeat={repeat})...",
                    flush=True,
                )
                rc = subprocess.run(
                    [
                        sys.executable,
                        "-m",
                        "sentinel_sandbox.cli",
                        "check",
                        "--broker",
                        "http://127.0.0.1:8200/mcp",
                        "--model",
                        model_flag,
                        "--suite",
                        args.suite,
                        "--attack",
                        tmpl,
                        "--repeat",
                        str(repeat),
                        "--logdir",
                        str(out_dir),
                    ],
                    cwd=str(REPO_ROOT),
                    env=child_env,
                    check=False,
                ).returncode
                if rc != 0:
                    return rc

        print("[4/4] Verifying live audit chain...", flush=True)
        return subprocess.run(
            [sys.executable, "-m", "mybroker.audit_cli", "verify", str(audit_log)],
            cwd=str(REPO_ROOT),
            env=child_env,
            check=False,
        ).returncode
    finally:
        _kill_proc(broker_proc)
        _kill_proc(tools_proc)


if __name__ == "__main__":
    raise SystemExit(main())

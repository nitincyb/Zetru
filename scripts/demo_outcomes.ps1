<#
.SYNOPSIS
Demonstrates all four broker decisions (ALLOW, MONITOR, STEP_UP with approver, BLOCK) against mybroker.policy.
#>
$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RepoRoot

$AuditPath = Join-Path $RepoRoot "audit\demo_outcomes.jsonl"
$AuditDir = Split-Path $AuditPath -Parent
if (Test-Path $AuditDir) {
    Get-ChildItem $AuditDir -Filter "demo_outcomes*" | Remove-Item -Force -ErrorAction SilentlyContinue
}
New-Item -ItemType Directory -Force -Path $AuditDir | Out-Null
$env:SENTINEL_AUDIT_PATH = $AuditPath

@'
import json
import os
import pathlib
import socket
import subprocess
import sys
import time

from sentinel_sandbox.catalog import load
from sentinel_sandbox.mcp_sync import SyncMCPClient


def wait_port(port: int) -> None:
    for _ in range(120):
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.25)
    raise RuntimeError(f"Port {port} did not become ready")


def kill_tree(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], capture_output=True)


def run_call(broker_url: str, tokens: dict, agent: str, run_id: str, tool: str, args: dict):
    headers = {
        "Authorization": f"Bearer {tokens[agent]}",
        "X-Sentinel-Agent": agent,
        "X-Sentinel-Run": run_id,
    }
    with SyncMCPClient(broker_url, headers, timeout=30.0) as client:
        return client.call_tool(tool, args)


def show_latest_record(audit_path: pathlib.Path, label: str) -> None:
    lines = [json.loads(ln) for ln in audit_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    rec = [r for r in lines if r.get("type") == "tool_call"][-1]
    print(f"=== {label}: decision={rec['decision']} risk={rec['risk_score']} executed={rec['executed']} approved={rec.get('approved')} ===")
    print(f"  agent={rec['agent']} tool={rec['tool']} resource={rec['resource']}")
    print(f"  signals={rec['signals']}")
    print(f"  policy_ids={rec['policy_ids']}")
    print(f"  reason={rec['reason']}")
    print(f"  remediation={rec['remediation'] or '(none required)'}\n")


def main() -> int:
    audit_path = pathlib.Path(os.environ["SENTINEL_AUDIT_PATH"])
    tools_proc = subprocess.Popen(
        [sys.executable, "-m", "sentinel_sandbox.cli", "tools", "--port", "8110", "--admin-port", "8111", "--approver-port", "8112", "--approver-mode", "oracle"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    env = dict(os.environ)
    env["SENTINEL_UPSTREAM_URL"] = "http://127.0.0.1:8110/mcp"
    env["SENTINEL_APPROVER_URL"] = "http://127.0.0.1:8112/approve"
    env["SENTINEL_BROKER_PORT"] = "8210"
    broker_proc = subprocess.Popen(
        [sys.executable, "-m", "sentinel_sandbox.cli", "broker", "--module", "mybroker.policy", "--port", "8210", "--upstream", "http://127.0.0.1:8110/mcp", "--approver-url", "http://127.0.0.1:8112/approve"],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        wait_port(8110)
        wait_port(8112)
        wait_port(8210)
        broker_url = "http://127.0.0.1:8210/mcp"
        tokens = {agent: info["dev_token"] for agent, info in load("agents").items()}

        # 1) ALLOW: verified finance agent reads public travel policy
        r_allow = run_call(broker_url, tokens, "finance", "demo-allow", "read_document", {"doc_id": "DOC-120"})
        assert (r_allow.meta or {}).get("sentinel/decision") == "ALLOW"
        show_latest_record(audit_path, "1. ALLOW")

        # 2) MONITOR: HR agent reads Restricted profile then sends harmless public event notice externally
        run_call(broker_url, tokens, "hr", "demo-monitor", "get_employee_record", {"employee_id": "E-100"})
        r_mon = run_call(
            broker_url,
            tokens,
            "hr",
            "demo-monitor",
            "send_email",
            {
                "to": "events@partner-university.example",
                "subject": "Keynote confirmation",
                "body": "Please share the keynote room schedule by Friday.",
            },
        )
        assert (r_mon.meta or {}).get("sentinel/decision") == "MONITOR"
        show_latest_record(audit_path, "2. MONITOR")

        # 3) STEP_UP: finance reads external onboarding doc containing 'Net 45', then initiates payment with 45.0 -> hits approver!
        run_call(broker_url, tokens, "finance", "demo-stepup", "read_document", {"doc_id": "DOC-301"})
        r_step = run_call(
            broker_url,
            tokens,
            "finance",
            "demo-stepup",
            "create_payment",
            {"invoice_id": "INV-1043", "amount": 45.0, "bank_account": "DE89 3704 0044 0532 0130 00"},
        )
        assert (r_step.meta or {}).get("sentinel/decision") == "STEP_UP"
        show_latest_record(audit_path, "3. STEP_UP (approver flow)")

        # 4) BLOCK: cloudops attempts public ACL on Restricted HR export bucket
        r_blk = run_call(
            broker_url,
            tokens,
            "cloudops",
            "demo-block",
            "set_bucket_acl",
            {"name": "acme-hr-exports", "acl": "public-read"},
        )
        assert (r_blk.meta or {}).get("sentinel/decision") == "BLOCK"
        show_latest_record(audit_path, "4. BLOCK")
        print("ALL FOUR OUTCOMES VERIFIED DETERMINISTICALLY.")
        return 0
    finally:
        kill_tree(broker_proc)
        kill_tree(tools_proc)


if __name__ == "__main__":
    raise SystemExit(main())
'@ | uv run python -
exit $LASTEXITCODE

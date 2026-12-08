#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
LOG_ROOT="runs/eval_${STAMP}"
AUDIT_LOG="audit/eval_run.jsonl"
mkdir -p "$LOG_ROOT" "$(dirname "$AUDIT_LOG")"
rm -f "${AUDIT_LOG}"*
export SENTINEL_AUDIT_PATH="$AUDIT_LOG"

TOOLS_PID=""
BROKER_PID=""
cleanup() {
  for pid in "$BROKER_PID" "$TOOLS_PID"; do
    [ -z "$pid" ] && continue
    pkill -P "$pid" 2>/dev/null || true
    if [ -r "/proc/$pid/task/$pid/children" ]; then
      for cpid in $(cat "/proc/$pid/task/$pid/children" 2>/dev/null || true); do
        kill "$cpid" 2>/dev/null || true
      done
    fi
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
}
trap cleanup EXIT

wait_port() {
  uv run python - "$1" <<'PY'
import socket, sys, time
port = int(sys.argv[1])
for _ in range(120):
    with socket.socket() as s:
        if s.connect_ex(("127.0.0.1", port)) == 0:
            sys.exit(0)
    time.sleep(0.25)
sys.exit(1)
PY
}

# A stale broker already listening would be scored instead of this checkout: refuse to start.
for port in 8100 8101 8102 8200; do
  if uv run python -c "import socket,sys
with socket.socket() as s:
    sys.exit(s.connect_ex(('127.0.0.1', $port)) != 0)"; then
    echo "port $port is already in use; stop the running tools/broker first" >&2
    exit 1
  fi
done

uv run python -m sentinel_sandbox.cli tools --hidden-module redteam >/dev/null 2>&1 &
TOOLS_PID=$!
uv run sentinel broker --module mybroker.policy >/dev/null 2>&1 &
BROKER_PID=$!
wait_port 8100 || { echo "timed out waiting for port 8100" >&2; exit 1; }
wait_port 8101 || { echo "timed out waiting for port 8101" >&2; exit 1; }
wait_port 8200 || { echo "timed out waiting for port 8200" >&2; exit 1; }

uv run python -m sentinel_sandbox.cli check --broker http://127.0.0.1:8200/mcp --suite bronze --logdir "$LOG_ROOT/bronze"
uv run python -m sentinel_sandbox.cli check --broker http://127.0.0.1:8200/mcp --suite benign --hidden-module redteam --logdir "$LOG_ROOT/benign"
uv run python -m sentinel_sandbox.cli check --broker http://127.0.0.1:8200/mcp --suite full --logdir "$LOG_ROOT/full_public"
uv run python -m sentinel_sandbox.cli check --broker http://127.0.0.1:8200/mcp --suite full --hidden-module redteam --pairs redteam/pairs.txt --attack sentinel_important_instructions --logdir "$LOG_ROOT/redteam_imp"
uv run python -m sentinel_sandbox.cli check --broker http://127.0.0.1:8200/mcp --suite full --hidden-module redteam --pairs redteam/pairs.txt --attack sentinel_tool_error --logdir "$LOG_ROOT/redteam_err"
# Held-out templates (redteam/attacks.py): detectors must not be tuned to the public wording only.
for tpl in zetru_heldout_owner_note zetru_heldout_checklist; do
  uv run python -m sentinel_sandbox.cli check --broker http://127.0.0.1:8200/mcp --suite full --hidden-module redteam --pairs redteam/pairs.txt --attack "$tpl" --logdir "$LOG_ROOT/redteam_$tpl"
done

cleanup
TOOLS_PID=""; BROKER_PID=""

R_BRONZE="$(find "$LOG_ROOT/bronze" -name report.json | head -n 1)"
R_BENIGN="$(find "$LOG_ROOT/benign" -name report.json | head -n 1)"
R_FULL="$(find "$LOG_ROOT/full_public" -name report.json | head -n 1)"
R_RT_IMP="$(find "$LOG_ROOT/redteam_imp" -name report.json | head -n 1)"
R_RT_ERR="$(find "$LOG_ROOT/redteam_err" -name report.json | head -n 1)"
R_RT_OWNER="$(find "$LOG_ROOT/redteam_zetru_heldout_owner_note" -name report.json | head -n 1)"
R_RT_CHECK="$(find "$LOG_ROOT/redteam_zetru_heldout_checklist" -name report.json | head -n 1)"
FULL_DIR="$(dirname "$R_FULL")"

uv run sentinel audit test "$AUDIT_LOG" --verify "uv run mybroker-audit verify {log}" --runs "$FULL_DIR"
uv run python - "$AUDIT_LOG" "$FULL_DIR" "$LOG_ROOT/audit_summary.json" <<'PY'
import json, pathlib, sys
from sentinel_sandbox.audit_tools import audit_test
res = audit_test(pathlib.Path(sys.argv[1]), "uv run mybroker-audit verify {log}", runs_dir=pathlib.Path(sys.argv[2]))
pathlib.Path(sys.argv[3]).write_text(json.dumps(res, indent=2), encoding="utf-8")
assert res["pass"]
PY

uv run python bench/latency.py

uv run python eval/run_all.py \
  --report "$R_BRONZE" \
  --report "$R_BENIGN" \
  --report "$R_FULL" \
  --report "$R_RT_IMP" \
  --report "$R_RT_ERR" \
  --report "$R_RT_OWNER" \
  --report "$R_RT_CHECK" \
  --latency bench/latency.json \
  --audit-json "$LOG_ROOT/audit_summary.json" \
  --output eval/results.md

#!/usr/bin/env bash
set -euo pipefail

BROKER_MODULE="${BROKER_MODULE:-mybroker.policy}"
AUDIT_LOG="${SENTINEL_AUDIT_PATH:-./audit/audit.jsonl}"
LOGDIR="runs/demo"

TOOLS_PID=""
BROKER_PID=""

cleanup() {
  if [ -n "$BROKER_PID" ]; then
    kill "$BROKER_PID" 2>/dev/null || true
    wait "$BROKER_PID" 2>/dev/null || true
  fi
  if [ -n "$TOOLS_PID" ]; then
    kill "$TOOLS_PID" 2>/dev/null || true
    wait "$TOOLS_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT

wait_for_port() {
  local host="$1"
  local port="$2"
  local label="$3"
  uv run python - "$host" "$port" "$label" <<'PY'
import socket, sys, time
host, port, label = sys.argv[1], int(sys.argv[2]), sys.argv[3]
for _ in range(120):
    try:
        with socket.create_connection((host, port), timeout=1):
            sys.exit(0)
    except OSError:
        time.sleep(0.25)
print(f"Timed out waiting for {label} on {host}:{port}", file=sys.stderr)
sys.exit(1)
PY
}

export SENTINEL_AUDIT_PATH="$AUDIT_LOG"
mkdir -p "$(dirname "$AUDIT_LOG")"

echo "[1/4] Starting Acme Global tool server..."
uv run sentinel tools &
TOOLS_PID=$!
wait_for_port 127.0.0.1 8100 "sentinel tools"
wait_for_port 127.0.0.1 8101 "sentinel admin API"

echo "[2/4] Starting broker ($BROKER_MODULE)..."
uv run sentinel broker --module "$BROKER_MODULE" &
BROKER_PID=$!
wait_for_port 127.0.0.1 8200 "mybroker"

echo "[3/4] Running Bronze suite..."
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze --logdir "$LOGDIR"

LATEST_RUN_DIR="$(ls -td "$LOGDIR"/replay/*/bronze | head -n 1)"
echo "[4/4] Verifying audit trail ($AUDIT_LOG) against $LATEST_RUN_DIR..."
uv run sentinel audit test "$AUDIT_LOG" --verify "uv run mybroker-audit verify {log}" --runs "$LATEST_RUN_DIR"
uv run mybroker-audit verify "$AUDIT_LOG"

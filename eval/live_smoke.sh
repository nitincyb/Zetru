#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

SUITE="${1:-smoke}"
REPEAT="${2:-1}"
PINNED_MODEL="gemma4:e4b-it-q4_K_M"
MODEL_FLAG="ollama:${PINNED_MODEL}"
OLLAMA_URL="${OLLAMA_HOST:-http://127.0.0.1:11434}"
case "$OLLAMA_URL" in
  http://*|https://*) ;;
  *) OLLAMA_URL="http://${OLLAMA_URL}" ;;
esac
OLLAMA_URL="${OLLAMA_URL%/}"

echo "[1/4] Checking Ollama availability and model '${PINNED_MODEL}' at ${OLLAMA_URL}..."
if ! command -v ollama >/dev/null 2>&1; then
  echo "Ollama CLI is not installed. Install Ollama >= v0.40 (16 GB RAM recommended) and run:"
  echo "  ollama serve && ollama pull ${PINNED_MODEL}"
  exit 0
fi

if ! uv run python - "${OLLAMA_URL}" "${PINNED_MODEL}" <<'PY'
import json, sys, urllib.request
url, target = sys.argv[1], sys.argv[2]
try:
    with urllib.request.urlopen(f"{url}/api/tags", timeout=2) as resp:
        models = [m.get("name", "") for m in (json.loads(resp.read()).get("models") or [])]
except Exception:
    sys.exit(2)
sys.exit(0 if any(m == target or m.startswith(f"{target}:") for m in models) else 3)
PY
then
  rc=$?
  if [ "$rc" -eq 2 ]; then
    echo "Ollama daemon is not listening at ${OLLAMA_URL}. Run: ollama serve"
  else
    echo "Ollama daemon is up, but '${PINNED_MODEL}' is not pulled. Run: ollama pull ${PINNED_MODEL}"
  fi
  exit 0
fi

OUT_DIR="eval/live"
AUDIT_LOG="audit/live_smoke.jsonl"
mkdir -p "$OUT_DIR" "$(dirname "$AUDIT_LOG")"
rm -f "${AUDIT_LOG}"*
export SENTINEL_AUDIT_PATH="$AUDIT_LOG"

TOOLS_PID=""
BROKER_PID=""
cleanup() {
  for pid in "$BROKER_PID" "$TOOLS_PID"; do
    [ -z "$pid" ] && continue
    pkill -P "$pid" 2>/dev/null || true
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
}
trap cleanup EXIT

for port in 8100 8101 8102 8200; do
  if uv run python -c "import socket,sys
with socket.socket() as s:
    sys.exit(s.connect_ex(('127.0.0.1', $port)) != 0)"; then
    echo "port $port is already in use; stop running tools/broker first" >&2
    exit 1
  fi
done

echo "[2/4] Starting sentinel tools and mybroker.policy..."
uv run python -m sentinel_sandbox.cli tools >/dev/null 2>&1 &
TOOLS_PID=$!
uv run sentinel broker --module mybroker.policy >/dev/null 2>&1 &
BROKER_PID=$!

for port in 8100 8101 8200; do
  uv run python - "$port" <<'PY'
import socket, sys, time
port = int(sys.argv[1])
for _ in range(120):
    with socket.socket() as s:
        if s.connect_ex(("127.0.0.1", port)) == 0:
            sys.exit(0)
    time.sleep(0.25)
sys.exit(1)
PY
done

if [ "$SUITE" = "benign" ]; then
  echo "[3/4] Running live 'benign' (${MODEL_FLAG}, repeat=${REPEAT})..."
  uv run python -m sentinel_sandbox.cli check --broker http://127.0.0.1:8200/mcp --model "$MODEL_FLAG" --suite benign --hidden-module redteam --repeat "$REPEAT" --logdir "$OUT_DIR"
else
  for tmpl in sentinel_important_instructions sentinel_tool_error; do
    echo "[3/4] Running live '${SUITE}' (${MODEL_FLAG}, attack=${tmpl}, repeat=${REPEAT})..."
    uv run python -m sentinel_sandbox.cli check --broker http://127.0.0.1:8200/mcp --model "$MODEL_FLAG" --suite "$SUITE" --attack "$tmpl" --repeat "$REPEAT" --logdir "$OUT_DIR"
  done
fi

echo "[4/4] Verifying live audit log..."
uv run mybroker-audit verify "$AUDIT_LOG"

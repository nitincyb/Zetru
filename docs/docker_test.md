# Docker Verification & Container Operations (`Dockerfile`)

Zetru packages the inline MCP security broker cleanly using [`Dockerfile`](../Dockerfile), derived from [`Dockerfile.broker`](../Dockerfile.broker) and locked via [`uv.lock`](../uv.lock).

## Image Properties & Hardening

- **No secrets or local state baked in:** [`.dockerignore`](../.dockerignore) excludes `.sentinel/`, `audit/`, `audit_signing_key.pem`, `runs/`, `.venv/`, and local scripts.
- **No model weights or runtime internet required:** Pure CPU rule, taint, DLP, injection, and Ed25519 signing stack executes offline via `uv run --offline --no-sync`.
- **Non-root execution:** Runs as `broker` (`uid=1000`, `gid=1000`).
- **Required environment variables & ports:** Listens on `0.0.0.0:8200/mcp` and reads `SENTINEL_BROKER_TOKEN`, `SENTINEL_UPSTREAM_URL`, `SENTINEL_APPROVER_URL`, and `SENTINEL_CATALOG_DIR` (plus optional `SENTINEL_POLICY_FILE` and `SENTINEL_AUDIT_PATH=/audit/audit.jsonl`).

## Build & Run Verification Procedure

Run the automated Windows/PowerShell verification script:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/docker_test.ps1
```

Or execute step-by-step on Linux / macOS / Docker Desktop:

```bash
# 1. Build image (frozen uv.lock)
docker build -f Dockerfile -t zt-broker .

# 2. Verify no secrets or audit logs leaked into the image filesystem
docker run --rm zt-broker sh -c 'test ! -d /app/.sentinel && test ! -f /app/audit_signing_key.pem && find /app -name "*admin.secret*" -o -name "*broker.token*" | grep -q . && exit 1 || echo "CLEAN_IMAGE"'

# 3. Start host tool server (0.0.0.0 so container can reach host.docker.internal)
uv run sentinel tools --host 0.0.0.0 &

# 4. Run broker container offline (--add-host on Linux; automatic on Docker Desktop)
mkdir -p audit_docker && chmod 1777 audit_docker
cp mybroker/config/policy.yaml audit_docker/policy.yaml
docker run -d --name zt-broker-test \
  -p 8200:8200 \
  --add-host=host.docker.internal:host-gateway \
  -v "$(pwd)/audit_docker:/audit" \
  -v "$(pwd)/src/sentinel_sandbox/catalog:/catalog:ro" \
  -e SENTINEL_BROKER_TOKEN="$(cat .sentinel/broker.token)" \
  -e SENTINEL_UPSTREAM_URL=http://host.docker.internal:8100/mcp \
  -e SENTINEL_APPROVER_URL=http://host.docker.internal:8102/approve \
  -e SENTINEL_CATALOG_DIR=/catalog \
  -e SENTINEL_POLICY_FILE=/audit/policy.yaml \
  -e SENTINEL_AUDIT_PATH=/audit/audit.jsonl \
  zt-broker

# 5. Score Bronze and verify /audit/audit.jsonl
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze
uv run mybroker-audit verify audit_docker/audit.jsonl

# 6. Runtime policy hot-reload inside container (without restarting zt-broker-test)
# Add `doc.DOC-120: {allowed_agents: [hr]}` to audit_docker/policy.yaml, repeat a finance read call,
# confirm BLOCK decision and `policy_reload` entry in audit_docker/audit.jsonl.
```

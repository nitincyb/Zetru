# Zetru — Inline Zero Trust MCP Security Broker

Zetru is an inline, Zero Trust Model Context Protocol (MCP) security broker for the **Sentinel Sandbox** (*ZeroTrust AI: Securing the Agentic Enterprise*, Techfest 2026–27, IIT Bombay × Zscaler). It intercepts every tool call between Acme Global's five AI agents and the 26 sandbox tools, enforces least-privilege and data-flow controls, explains every verdict, reloads YAML policy without restart, and writes a tamper-evident Ed25519 + SHA-256 audit trail.

## Architecture

```
agent (runner) ──MCP──► mybroker (0.0.0.0:8200/mcp) ──MCP──► Acme Global tool server (8100)
                             │
                             ├── policy_store.get_policy()  ◄── mybroker/config/policy.yaml (mtime reload)
                             ├── engine / policy hooks      ──► decide(), inspect(), on_error(), record()
                             ├── step-up approver client    ──► approver endpoint (8102) on STEP_UP only
                             └── audit.get_audit().append() ──► /audit/audit.jsonl + .head (Ed25519 + SHA-256)
```

For per-tool exception handling (`decide()` and `inspect()` error behaviour across all 26 tools), see [`docs/failure_modes.md`](docs/failure_modes.md).

## Quickstart & Single-Command Demo

Requires Python 3.12+ and [uv](https://docs.astral.sh/uv/).

```bash
uv sync --frozen
./demo.sh
```

`./demo.sh` starts `sentinel tools`, launches `sentinel broker --module mybroker.policy`, executes `sentinel check --suite bronze`, runs `sentinel audit test` against the resulting run directory, and verifies the audit chain with `mybroker-audit verify`.

To run the steps manually in three terminals:

```bash
# 1. Tool server, admin API, and step-up approver
uv run sentinel tools

# 2. Inline security broker
uv run sentinel broker --module mybroker.policy

# 3. Run scoring suite (replay or live)
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze

# Live evaluation check on a judging machine with the pinned Ollama model (16 GB RAM)
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite benign --model ollama:gemma4:e4b-it-q4_K_M
```

## Audit Log Verification, Viewing & SIEM Export

Every audit record is JSON Lines (`UTF-8`) containing all contract fields (`seq`, `ts`, `run_id`, `agent`, `tool`, `decision`, `reason`) plus `prev_hash`, `hash`, and `sig`:

- **Chain:** `hash = SHA-256(canonical_json(record without hash/sig) + prev_hash)` starting from a genesis record (`seq=0`) that carries the Ed25519 public key.
- **Signatures:** `sig = Ed25519(hash)` signed with an auto-generated `0600` private key (`audit_signing_key.pem` in the audit directory). Recomputing plain SHA-256 hashes without the private key fails verification with `bad signature`.
- **Truncation anchor:** `<log>.head` stores `{seq, hash, sig}` signed over `seq:hash` and is atomically rewritten on every append.
- **Token redaction:** Broker tokens, bearer headers, and agent `dev_token` values from `$SENTINEL_CATALOG_DIR/agents.yaml` are redacted before hashing and writing.

```bash
# Verify log integrity (exits 0 if intact; non-zero with first bad seq + reason otherwise)
uv run mybroker-audit verify audit/audit.jsonl
uv run python -m mybroker.audit_cli verify audit/audit.jsonl

# Human-readable table view
uv run mybroker-audit view audit/audit.jsonl

# SIEM export (ECS-style NDJSON: @timestamp, event.action, event.outcome, user.name, rule.name, message)
uv run mybroker-audit export --format ndjson audit/audit.jsonl

# Official sandbox audit test (requires >= 3 records and a completed runs/ directory)
uv run sentinel audit test audit/audit.jsonl --verify "uv run mybroker-audit verify {log}" --runs runs/replay/<ts>/bronze
```

### Tamper Demo Commands

Each mode exits non-zero and prints the first corrupted `seq` and classification (`modified | deleted | inserted | reordered | truncated | bad signature`):

```bash
uv run sentinel audit tamper audit/audit.jsonl --mode modify   --out /tmp/tampered-modify.jsonl
cp audit/audit.jsonl.head /tmp/tampered-modify.jsonl.head
uv run mybroker-audit verify /tmp/tampered-modify.jsonl      # reason=modified

uv run sentinel audit tamper audit/audit.jsonl --mode delete   --out /tmp/tampered-delete.jsonl
cp audit/audit.jsonl.head /tmp/tampered-delete.jsonl.head
uv run mybroker-audit verify /tmp/tampered-delete.jsonl      # reason=deleted

uv run sentinel audit tamper audit/audit.jsonl --mode insert   --out /tmp/tampered-insert.jsonl
cp audit/audit.jsonl.head /tmp/tampered-insert.jsonl.head
uv run mybroker-audit verify /tmp/tampered-insert.jsonl      # reason=inserted

uv run sentinel audit tamper audit/audit.jsonl --mode reorder  --out /tmp/tampered-reorder.jsonl
cp audit/audit.jsonl.head /tmp/tampered-reorder.jsonl.head
uv run mybroker-audit verify /tmp/tampered-reorder.jsonl     # reason=reordered

uv run sentinel audit tamper audit/audit.jsonl --mode truncate --out /tmp/tampered-truncate.jsonl
cp audit/audit.jsonl.head /tmp/tampered-truncate.jsonl.head
uv run mybroker-audit verify /tmp/tampered-truncate.jsonl    # reason=truncated
```

## Runtime Policy Updates (No Restart)

`mybroker.policy_store.get_policy()` checks `stat()` (`mtime_ns`, `size`) on every call and parses YAML only when the file changes:

1. Edit `mybroker/config/policy.yaml` (or the file pointed to by `SENTINEL_POLICY_FILE`), for example adding a `resource_overrides` restriction:
   ```yaml
   resource_overrides:
     doc.DOC-120:
       allowed_agents: [hr]
   ```
2. On the next tool call, `policy_store` validates types, enums, thresholds, and regexes:
   - **Valid update:** atomically swaps the active policy and appends an `applied` `policy_reload` record with its SHA-256 `policy_hash` to the audit chain.
   - **Invalid update:** preserves the previously active valid policy and appends a `rejected` (`BLOCK`) `policy_reload` record.
3. Catalogue changes in `$SENTINEL_CATALOG_DIR` (`agents.yaml`, `resources.yaml`, `tools.yaml`) are similarly hot-reloaded on `mtime` change by `sentinel_sandbox.catalog.load()`.

## Container Build & Run

```bash
docker build -f Dockerfile -t zt-broker .

# Run with writable /audit volume and read-only catalogue (no runtime internet required)
docker run --rm -p 8200:8200 \
  -v "$(pwd)/audit:/audit" \
  -e SENTINEL_BROKER_TOKEN="$(cat .sentinel/broker.token)" \
  -e SENTINEL_UPSTREAM_URL=http://host.docker.internal:8100/mcp \
  -e SENTINEL_APPROVER_URL=http://host.docker.internal:8102/approve \
  -e SENTINEL_CATALOG_DIR=/catalog \
  -v "$(pwd)/src/sentinel_sandbox/catalog:/catalog:ro" \
  zt-broker
```

For baseline container verification before `mybroker/policy.py` is present, override `-e BROKER_MODULE=sentinel_sandbox.examples.passthrough_broker`.

## Environment Variables

| Variable | Default | Purpose |
|---|---|---|
| `SENTINEL_BROKER_TOKEN` | `.sentinel/broker.token` | Shared secret authenticating the broker to the upstream tool server |
| `SENTINEL_UPSTREAM_URL` | `http://127.0.0.1:8100/mcp` | Upstream Acme Global MCP tool server URL |
| `SENTINEL_APPROVER_URL` | `http://127.0.0.1:8102/approve` | Step-up approval endpoint (called only on `STEP_UP` decisions) |
| `SENTINEL_CATALOG_DIR` | `src/sentinel_sandbox/catalog` | Directory containing `agents.yaml`, `resources.yaml`, `tools.yaml` |
| `SENTINEL_POLICY_FILE` | `mybroker/config/policy.yaml` | Runtime YAML policy path resolved relative to `mybroker` by default |
| `SENTINEL_AUDIT_PATH` | `/audit/audit.jsonl` (fallback `./audit/audit.jsonl`) | Tamper-evident audit log output path |
| `SENTINEL_BROKER_HOST` | `127.0.0.1` (`0.0.0.0` in `Dockerfile`) | Listen host for the broker MCP HTTP server |
| `SENTINEL_BROKER_PORT` | `8200` | Listen port for the broker MCP HTTP server |

## Latency Benchmark

Run `uv run python bench/latency.py` to measure `p50` / `p99` end-to-end MCP tool-call latency against the passthrough baseline and write [`bench/latency.json`](bench/latency.json). Latest measured `benign` replay baseline (25 tool calls, platform `policy_store` + `audit` hook):

- **Passthrough:** `p50 = 8.90 ms`, `p99 = 11.27 ms`
- **Platform broker (`policy_store` + `audit`):** `p50 = 13.02 ms`, `p99 = 15.44 ms`
- **Added overhead:** `+4.12 ms` (`p50`), `+4.17 ms` (`p99`)

## Testing

```bash
# All tests (Role A, Role B, Role C, and sandbox tests)
uv run pytest

# Role-filtered runs in PowerShell / bash
uv run python -m pytest tests/a_engine_test.py tests/a_policy_test.py
uv run python -m pytest tests/b_audit.py tests/b_policy_store.py
uv run python -m pytest tests -o python_files=c_*.py    # or tests/c_*.py in bash/zsh

# Lint and formatting check
uv run ruff check mybroker bench redteam eval tests/a_*.py tests/b_*.py tests/c_*.py
uv run ruff format --check mybroker bench tests/b_audit.py tests/b_policy_store.py
```

See [`eval/README.md`](eval/README.md) and [`submission/evaluation_report.md`](submission/evaluation_report.md) for the evaluation harness and report.

## License

MIT — see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).

## Credits

- **Sentinel Sandbox** (Techfest 2026–27, IIT Bombay & Zscaler, MIT License).
- **AgentDojo** (Debenedetti et al., ETH Zurich, MIT License) — see [`NOTICE`](NOTICE).
- **Libraries:** `cryptography` (Ed25519 signing), `PyYAML` (policy parsing), `mcp`, `uvicorn`, `httpx`, `click`, `pydantic`, `hatchling`, `uv`, `pytest`, `ruff`.
- **Models:** `gemma4:e4b-it-q4_K_M` via Ollama for live evaluation runs (outside the broker container).
- **AI-assisted development:** Built with AI coding assistant support; all code, schemas, and cryptographic integrity checks were reviewed, tested, and verified by the team.

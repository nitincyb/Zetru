# Zetru — Inline Zero Trust MCP Security Broker

Inline MCP security broker for the **Sentinel Sandbox** (*ZeroTrust AI: Securing the Agentic Enterprise*, Techfest 2026-27, IIT Bombay x Zscaler).

## Architecture

```
agent (runner) ──MCP──► mybroker (0.0.0.0:8200/mcp) ──MCP──► Acme Global tool server
                             │
                             ├─► policy_store (runtime YAML reload)
                             ├─► engine / policy (decide, inspect, on_error)
                             └─► audit (Ed25519 + SHA-256 hash chain + signed head)
```

## Quickstart

```bash
uv sync --frozen
./demo.sh
```

## Audit Log & Verification

```bash
uv run mybroker-audit verify audit/audit.jsonl
uv run mybroker-audit view audit/audit.jsonl
uv run mybroker-audit export --format ndjson audit/audit.jsonl
```

## Runtime Policy Updates

Policy lives in `mybroker/config/policy.yaml` (override via `SENTINEL_POLICY_FILE`). Changes are detected by `mtime` and swapped atomically without restarting the broker.

## Environment Variables

- `SENTINEL_BROKER_TOKEN`
- `SENTINEL_UPSTREAM_URL`
- `SENTINEL_APPROVER_URL`
- `SENTINEL_CATALOG_DIR`
- `SENTINEL_POLICY_FILE`
- `SENTINEL_AUDIT_PATH`

## License

MIT (see [LICENSE](LICENSE) and [NOTICE](NOTICE)).

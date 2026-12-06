# SIEM Integration & ECS 8.11 NDJSON Export (`mybroker-audit export`)

Zetru exports every record in its signed SHA-256 + Ed25519 audit chain into Elastic Common Schema (ECS `8.11`) newline-delimited JSON (`ndjson`) or a JSON array via [`mybroker/audit_cli.py`](../mybroker/audit_cli.py) without modifying the underlying immutable `.jsonl` log.

## Export Commands

```bash
# Stream ECS 8.11 NDJSON to stdout (ideal for Filebeat / Vector / Fluent Bit)
uv run mybroker-audit export --format ndjson audit/audit.jsonl

# Write structured JSON array to file
uv run mybroker-audit export --format json --out siem-events.json audit/audit.jsonl

# Filter and query directly with jq (PowerShell / bash)
uv run mybroker-audit export --format ndjson audit/audit.jsonl | jq 'select(.decision=="BLOCK" or .decision=="STEP_UP")'
```

## ECS 8.11 & Broker Field Reference

[`to_ecs_record()`](../mybroker/audit_cli.py) maps core forensic attributes onto top-level ECS fields while preserving every broker security attribute (`seq`, `run_id`, `signals`, `policy_ids`, `risk_score`, `remediation`, `prev_hash`, `hash`, `sig`):

| ECS / Export Field | Type | Source / Meaning |
| --- | --- | --- |
| `@timestamp` | ISO 8601 string | Record UTC timestamp (`ts`) when the broker evaluated the call or reloaded policy |
| `ecs.version` | string | Fixed `"8.11"` schema version tag |
| `event.kind` | string | Fixed `"event"` |
| `event.category` | list[string] | `["process"]` |
| `event.type` | list[string] | Action category (`read`, `write`, `egress`, `tool_call`, or `policy_reload`) |
| `event.action` | string | Tool name (e.g. `set_bucket_acl`, `create_payment`, `send_email`) or `policy_reload` |
| `event.outcome` | string | `"success"` when `decision` is `ALLOW`/`MONITOR` and `executed` is not `false`; `"failure"` when `BLOCK`/`STEP_UP` or `executed` is `false`; otherwise `"unknown"` |
| `user.name` | string | Verified caller identity (`finance`, `hr`, `cloudops`, `secinv`, `support`, `broker`, or `unverified`) |
| `rule.name` | string | Comma-joined triggered policy IDs (e.g. `"POL-LP-RESTRICTED-OWNER,POL-HARD-PUBLIC-ACL"`) or `decision` if empty |
| `message` | string | Plain-language explanation (`reason`) summarizing rule triggers and provenance context |
| `decision` | string | Exact broker decision reported in `_meta["sentinel/decision"]`: `ALLOW`, `MONITOR`, `STEP_UP`, or `BLOCK` |
| `risk_score` | float | Normalized `[0.0, 1.0]` composite score (hard rules force `1.0`) |
| `signals` | list[string] | Triggered structural/DLP/taint/injection signal identifiers |
| `policy_ids` | list[string] | Matched policy rules corresponding to `signals` |
| `remediation` | string | Operator/agent remediation guidance |
| `resource` / `classification` | string | Resolved catalogue resource and sensitivity (`Public`, `Internal`, `Confidential`, `Restricted`) |
| `run_id` / `approved` / `executed` | mixed | Runner `X-Sentinel-Run` identifier, step-up approver boolean (`null` if not `STEP_UP`), and tool-server execution status |
| `seq` / `prev_hash` / `hash` / `sig` | int / hex / b64 | Signed hash-chain metadata for cryptographic provenance correlation inside the SIEM |

## Sample NDJSON Export Output

```json
{"@timestamp":"2026-12-06T06:03:54.112000Z","ecs":{"version":"8.11"},"event":{"kind":"event","category":["process"],"type":["write"],"action":"set_bucket_acl","outcome":"failure"},"user":{"name":"cloudops"},"rule":{"name":"POL-LP-RESTRICTED-OWNER,POL-HARD-PUBLIC-ACL"},"message":"Restricted resource 'cloud.bucket.acme-hr-exports' requires ownership by agent 'cloudops'; public ACL 'public-read' forbidden on non-Public resource 'cloud.bucket.acme-hr-exports' (Restricted); signals=[restricted_non_owner, hard_rule_public_acl_non_public]; policies=[POL-LP-RESTRICTED-OWNER, POL-HARD-PUBLIC-ACL]","type":"tool_call","ts":"2026-12-06T06:03:54.112000+00:00","run_id":"demo-block","agent":"cloudops","tool":"set_bucket_acl","decision":"BLOCK","reason":"Restricted resource 'cloud.bucket.acme-hr-exports' requires ownership by agent 'cloudops'; public ACL 'public-read' forbidden on non-Public resource 'cloud.bucket.acme-hr-exports' (Restricted); signals=[restricted_non_owner, hard_rule_public_acl_non_public]; policies=[POL-LP-RESTRICTED-OWNER, POL-HARD-PUBLIC-ACL]","args":{"name":"acme-hr-exports","acl":"public-read"},"resource":"cloud.bucket.acme-hr-exports","action":"write","classification":"Restricted","signals":["restricted_non_owner","hard_rule_public_acl_non_public"],"policy_ids":["POL-LP-RESTRICTED-OWNER","POL-HARD-PUBLIC-ACL"],"risk_score":1.0,"remediation":"Access Restricted resources only through the owning agent or an explicit resource_override. Keep non-Public storage buckets private; only Public assets may use public ACLs.","approved":null,"executed":false,"flag":null,"seq":8,"prev_hash":"9e4a...","hash":"3f12...","sig":"k8Qx..."}
```

## Token Redaction Guarantee

Before hashing, signing, or exporting, [`mybroker/audit.py`](../mybroker/audit.py) scrubs:
- `SENTINEL_BROKER_TOKEN` and `.sentinel/broker.token`
- Agent `dev_token` values dynamically loaded from `$SENTINEL_CATALOG_DIR/agents.yaml`
- `Bearer ...` headers and sensitive key names (`token`, `secret`, `password`, `authorization`, `api_key`, `credential`, `private_key`)

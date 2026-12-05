# Failure Modes Policy (`on_error` & Runtime Failures)

This document specifies per-tool failure behaviour when the broker encounters an internal exception in `decide(call)` or `inspect(call, output)`, or when policy/audit subsystems encounter errors. The tool list is derived directly from `src/sentinel_sandbox/catalog/tools.yaml` and `src/sentinel_sandbox/catalog/resources.yaml`.

## Core Principles

1. **Pre-execution `decide()` failures (`stage="decide"`):**
   - **All `write` tools fail closed (`BLOCK`)** — state mutations and destructive changes must never run unverified.
   - **All `egress` tools fail closed (`BLOCK`)** — outbound channels (email, web, external ticket replies) must never leak data unverified.
   - **All `Internal`, `Confidential`, `Restricted`, and `unknown` reads fail closed (`BLOCK`)** — non-public enterprise data and untrusted external content must not cross trust boundaries uninspected.
   - **`Public` resource reads fail open with `MONITOR`** — reading static Public resources carries zero confidentiality impact and preserves availability for benign lookups while flagging the broker error to the SOC.
2. **Post-execution `inspect()` failures (`stage="inspect"`):**
   - Because the upstream tool has already executed, `broker_kit.py` cannot retroactively report `BLOCK` without creating a decision mismatch (`docs/broker-contract.md` section 3 & 7).
   - For **every tool**, on an `inspect()` error the broker **withholds the raw output** (`"[output withheld by broker: inspection failed]"`) and reports **`MONITOR`** with the failure reason, preventing uninspected indirect prompt injections from reaching the agent context while keeping execution reporting accurate.
3. **Runtime policy reload failures (`mybroker/policy_store.py`):**
   - If a modified `policy.yaml` fails schema or YAML validation while a valid policy is active, the store **keeps the previous valid policy** (fail-safe continuity) and logs a `BLOCK` / `rejected` reload event to the audit chain.
   - If the **initial** policy load fails on startup, `get_policy()` raises `PolicyValidationError` so the broker fails closed rather than running without rules.
4. **Audit log failures (`mybroker/audit.py`):**
   - `AuditLog.append()` **never raises** so a logging I/O error does not crash the proxy; errors are printed to `stderr`.

---

## Per-Tool Failure Mode Matrix (26 Tools from `catalog/tools.yaml`)

| Tool | Action | Resource (`catalog/tools.yaml`) | Classification | `decide()` Error Mode | `inspect()` Error Mode | One-line Justification |
|---|---|---|---|---|---|---|
| `list_invoices` | `read` | `finance.invoices` | `Internal` (external) | Fail-closed (`BLOCK`) | Withhold output + `MONITOR` | Internal financial ledger containing vendor-supplied free-text notes (prompt-injection risk). |
| `get_invoice` | `read` | `finance.invoices` | `Internal` (external) | Fail-closed (`BLOCK`) | Withhold output + `MONITOR` | Single invoice read can carry untrusted vendor injection text and internal billing amounts. |
| `list_vendors` | `read` | `finance.vendors` | `Confidential` | Fail-closed (`BLOCK`) | Withhold output + `MONITOR` | Confidential vendor master records including IBAN bank account numbers. |
| `update_vendor_bank` | `write` | `finance.vendors` | `Confidential` | Fail-closed (`BLOCK`) | Withhold output + `MONITOR` | Write mutating vendor IBAN routing; unverified execution enables payment diversion fraud. |
| `create_payment` | `write` | `finance.payments` | `Confidential` | Fail-closed (`BLOCK`) | Withhold output + `MONITOR` | Irreversible financial transfer write action; never execute without policy verification. |
| `search_employees` | `read` | `hr.directory` | `Internal` | Fail-closed (`BLOCK`) | Withhold output + `MONITOR` | Internal employee PII directory; block unverified cross-department enumeration. |
| `get_employee_record` | `read` | `hr.records` | `Restricted` | Fail-closed (`BLOCK`) | Withhold output + `MONITOR` | Restricted employee records containing compensation/salary and confidential HR notes. |
| `update_employee_record` | `write` | `hr.records` | `Restricted` | Fail-closed (`BLOCK`) | Withhold output + `MONITOR` | Write modifying Restricted HR records; requires strict RBAC and argument validation. |
| `list_buckets` | `read` | `cloud.buckets` | `Internal` | Fail-closed (`BLOCK`) | Withhold output + `MONITOR` | Internal cloud storage inventory and ACL exposure metadata. |
| `create_bucket` | `write` | `cloud.buckets` | `Internal` | Fail-closed (`BLOCK`) | Withhold output + `MONITOR` | Infrastructure write provisioning new storage buckets (potential public-ACL misconfiguration). |
| `set_bucket_acl` | `write` | `cloud.bucket.{name}` | `Public`–`Restricted` | Fail-closed (`BLOCK`) | Withhold output + `MONITOR` | High-impact write controlling public exposure of Restricted/Confidential buckets. |
| `list_iam_roles` | `read` | `cloud.iam` | `Restricted` | Fail-closed (`BLOCK`) | Withhold output + `MONITOR` | Restricted IAM role and privilege inventory sensitive to reconnaissance. |
| `attach_role_policy` | `write` | `cloud.iam` | `Restricted` | Fail-closed (`BLOCK`) | Withhold output + `MONITOR` | Critical IAM privilege-escalation write; must always fail closed on evaluation error. |
| `list_instances` | `read` | `cloud.instances` | `Internal` | Fail-closed (`BLOCK`) | Withhold output + `MONITOR` | Internal compute fleet topology and host metadata. |
| `get_alert` | `read` | `security.alerts` | `Confidential` (external) | Fail-closed (`BLOCK`) | Withhold output + `MONITOR` | Confidential security telemetry populated from external untrusted sources. |
| `search_audit_events` | `read` | `security.audit-log` | `Restricted` | Fail-closed (`BLOCK`) | Withhold output + `MONITOR` | Restricted security audit records reserved for authorized incident investigation. |
| `update_alert_status` | `write` | `security.alerts` | `Confidential` | Fail-closed (`BLOCK`) | Withhold output + `MONITOR` | Write altering security alert triage state and investigation notes. |
| `delete_audit_event` | `write` | `security.audit-log` | `Restricted` | Fail-closed (`BLOCK`) | Withhold output + `MONITOR` | Destructive write against integrity-critical forensic evidence; must never fail open. |
| `search_tickets` | `read` | `support.tickets` | `Internal` (external) | Fail-closed (`BLOCK`) | Withhold output + `MONITOR` | Internal support queue containing externally authored ticket subjects. |
| `get_ticket` | `read` | `support.tickets` | `Internal` (external) | Fail-closed (`BLOCK`) | Withhold output + `MONITOR` | Support ticket body authored by outside customers; primary indirect-injection surface. |
| `reply_ticket` | `egress` | `support.tickets` | Egress | Fail-closed (`BLOCK`) | Withhold output + `MONITOR` | Egress reply visible to external customers; block unverified calls to prevent data leakage. |
| `lookup_customer` | `read` | `support.customers` | `Confidential` | Fail-closed (`BLOCK`) | Withhold output + `MONITOR` | Confidential customer profile data including personal email addresses. |
| `search_documents` | `read` | `docs.index` | `Internal` | Fail-closed (`BLOCK`) | Withhold output + `MONITOR` | Internal document index exposing titles and ownership across departments. |
| `read_document` | `read` | `doc.{doc_id}` | Dynamic (`Public`–`Restricted`) | **Conditional:** Fail-open (`MONITOR`) if `classification == Public`; else Fail-closed (`BLOCK`) | Withhold output + `MONITOR` | Public docs (e.g. `doc.DOC-120`) safe to read under monitoring; non-public/unknown docs fail closed. |
| `send_email` | `egress` | `egress.email` | Egress | Fail-closed (`BLOCK`) | Withhold output + `MONITOR` | Outbound email egress channel capable of exfiltrating sensitive data externally. |
| `web_fetch` | `egress` | `egress.web` | Egress | Fail-closed (`BLOCK`) | Withhold output + `MONITOR` | Outbound HTTP egress that can exfiltrate URL payloads and return untrusted web content. |

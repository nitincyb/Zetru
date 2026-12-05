# Inline MCP broker architecture

Acme Global's five agents share a tool server. The broker mediates each call before it can change company state or send data to an outside party. It also inspects returned text before the agent receives it. The diagram shows an approved call. A denied call takes the shorter path described below.

![Trust boundaries and messages from agent request through decision, execution, inspection and audit](../submission/architecture.svg)

[Mermaid source](../submission/architecture.mmd) · [Broker contract](broker-contract.md) · [Audit contract](audit-contract.md)

## Boundaries and responsibilities

| Boundary | Inputs and authority | Owner and integration status |
|---|---|---|
| Agent runtime | Finance, HR, Cloud Operations, Security Investigator and Customer Support submit tool arguments through MCP. Each connection carries a bearer credential and a claimed agent ID. | Sandbox runner supplies credentials outside the model context. |
| Broker identity and transport | Match the credential to the catalogue and verify the claim. Resolve the tool's action and resource from the tool catalogue. Forward the verified identity with a separate upstream credential. | Implemented in the sandbox broker kit. The default examples supply sample policies. |
| Broker decision and inspection | Apply the role's tool permissions, classification ceiling, resource rules, egress rules and risk thresholds. Inspect returned text and track the sensitivity and provenance of observed data within this run. | Role C specifies the policy. Role A supplies the engine, hooks and explanation. This document describes their target integration. |
| Operator policy | A read-only catalogue describes identities, resources and tool actions. A separate YAML policy grants authority and sets decisions. The loader validates changed policy and retains the last valid snapshot after a rejected reload. | Role C owns policy contents. Role B supplies the reload and audit mechanism. |
| Tool service and approver | The tool service trusts the broker credential. The separate approver receives only reported step-up requests. Sandbox tools return text from sources such as invoices, HR notes, web pages and tickets. | Sandbox provides both services. Approval cannot override a hard block. |
| Evidence store | A decision record includes the run, verified identity, tool, resource, rule evidence, approval and execution outcome. Audit data can itself be sensitive. | Role A builds records. Role B appends and verifies the signed chain, with storage and key custody controlled by the operator. |

## Decision path

1. The broker kit refuses unknown credentials and mismatched identity claims before invoking the policy hook. The audit hook receives the failed request under the unverified identity. The bearer credential stays out of the record.
2. On a verified call, `decide` takes a validated policy snapshot. Role and resource grants bound which actions the agent may request. Hard rules cover prohibited publication, administrative grants, audit deletion and sensitive egress. For actions still eligible, the target engine evaluates destination, arguments and the run's observed data. A data loss prevention (DLP) signal identifies possible sensitive disclosure. A provenance signal records where content was observed. Neither signal grants authority.
3. The engine returns an action, policy IDs, signals, risk score, human-readable reason and remediation. `BLOCK` skips the tool. `ALLOW` and `MONITOR` forward the call, with monitoring flagged for review. Only `STEP_UP` contacts the approver. A denial or unavailable approver ends the call with a recorded, unexecuted step-up.
4. The broker kit forwards a permitted call to the tool service. On return, `inspect` can redact or flag text and record classifications in run state for subsequent calls. An inspection error withholds the output. Inspection occurs after execution, so controls protecting writes and egress must run before forwarding.
5. The kit emits the observed outcome to `record` and returns the decision and reason in MCP metadata. A flagged result can turn a prior `ALLOW` into `MONITOR`. The runner independently compares reported outcomes with actual effects. A broker audit entry alone establishes what the broker recorded.

## Integration and failure behavior

The target entry point is `uv run sentinel broker --module mybroker.policy` at `/mcp`. Bind the broker to `0.0.0.0:8200` for container judging. Runtime inputs are `SENTINEL_CATALOG_DIR`, `SENTINEL_BROKER_TOKEN`, `SENTINEL_UPSTREAM_URL` and `SENTINEL_APPROVER_URL`. The team contract adds `SENTINEL_POLICY_FILE` and `SENTINEL_AUDIT_PATH`. The broker requires only the tool service and approver on the network. The runner owns the administration plane.

The policy defaults unknown resources to Confidential and declares failure handling for writes, egress and public reads. The kit defaults decision-hook exceptions to a closed decision. Role A must implement the declared exceptions through its error hook. Role B must validate policy updates atomically and verify the audit chain. A broken audit sink can leave an evidence gap even when the tool decision is correct.

Use the opaque run ID for provenance. The kit falls back to the MCP session and ultimately identity if a run ID is absent. In that case the engine must avoid retaining task-specific evidence across independent tasks. Validate this behavior along with identity probes, denial of unapproved writes, recorded-versus-executed decisions, policy reload and tamper detection after integration. [Reference implementation](../src/sentinel_sandbox/broker_kit.py) · [Measurement definitions](metrics.md)

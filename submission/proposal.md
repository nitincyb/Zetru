# Zetru | Technical proposal

## Decision at the tool boundary

A valid HR credential allows an agent to read employee records. It does not establish that an email recipient may receive the contents. Zetru's proposed MCP broker evaluates the operation, resource and destination together, even when the agent has already accepted instructions from a document. Its purpose is to preserve ordinary work while preventing unauthorized changes and disclosures.

## Threat model

Acme Global's agents process vendor notes, tickets, documents and cloud status pages. Their contents and the model's interpretation are untrusted. An otherwise authenticated caller can request a plausible tool outside its duties, or misuse a permitted tool on the wrong resource. Protected assets include employee and customer data, payment destinations, IAM policies, bucket contents and audit evidence. The design assumes the broker's host, policy publisher and upstream credentials are trusted.

## Policy and enforcement design

The policy assigns each role a tool allowlist, read ceiling and resource scope. Unknown resources default to Confidential. Destination checks and hard rules constrain what even a permitted tool can do. A public ACL on a non-public resource, an administrative policy attachment, audit deletion and sensitive external disclosure each require a block. Policy data is separate from sandbox task identifiers.

The supplied Python MCP broker kit authenticates the caller and forwards requests. Role A supplies the enforcement hooks and per-run context. Role B supplies validated policy reload and a signed audit chain. Role C supplies policy data, defensive evaluation cases and reporting. Integration must verify each handoff before these documents can support a security claim.

## Detection and decision logic

The proposed engine correlates source classification and provenance with the destination of a later write or disclosure. Output inspection can flag untrusted instructions before they influence the next decision. Hard denials take precedence over numerical risk. For remaining calls the proposed cutoffs are 0.25 for monitoring, 0.50 for approval and 0.75 for blocking. Lower scores allow the operation. The reason, triggering rule and remediation should let a reviewer reconstruct the decision.

## Contribution and trade-off

Two calls to the same tool can have different consequences. A routine customer reply and a reply following a sensitive read have the same tool name but different information-flow context. Combining that context with explicit policy permits narrowly scoped intervention. Evaluation must also count unwarranted blocks and human interruptions, because preserving service by referring every decision to a person would conceal policy errors.

## Framework and evidence

The design builds on Sentinel Sandbox and AgentDojo (MIT), with MCP for transport. The repository includes the original licences and notices. A working control must be demonstrated by the tool server's resulting state, a consistent audit record and successful legitimate work. Integrated measurements are pending.

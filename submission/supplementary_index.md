# Role C handoff

| Artifact | Review purpose |
| --- | --- |
| [Policy](../mybroker/config/policy.yaml) and [contract](../mybroker/contract.py) | Five role grants, resource scope, thresholds and failure defaults |
| [Policy tests](../tests/c_policy.py) | Check schema and reconcile grants and deliberate denials with the catalogue |
| [Threat model](../docs/threat_model.md) | Public outcomes, taxonomy mappings and residual exposure |
| [Architecture](../docs/architecture.md), [diagram](architecture.svg), [Mermaid source](architecture.mmd) | Trust boundaries and ownership across the three roles |
| [Defensive scenarios](../redteam/) and [workflow tests](../tests/c_redteam.py) | Exercise benign tasks through a passthrough broker |
| [Evaluation tooling](../eval/) and [results](../eval/results.md) | Reproduce checks and identify missing measurements |
| [Technical proposal](proposal.pdf) and [editable draft](proposal.md) | Competition proposal |
| [Evaluation report](evaluation_report.pdf) and [editable draft](evaluation_report.md) | Competition scorecard and limitations |
| [PDF build and validation](build_pdfs.py) | Build both PDFs and verify paper size, page count and minimum type size |
| [Video shot list](video_script.md) and [README snippets](readme_snippets.md) | Round 2 recording and Role B integration |

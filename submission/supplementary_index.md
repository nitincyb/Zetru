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

## Verified before integration

The eight additional benign reference workflows completed against the bundled passthrough broker over loopback MCP. Their utility checks passed and the empty-answer, unchanged-state controls failed as expected. Read-only workflows used the scripted reference answers. The policy tests accounted for 26 tools across five roles. Twelve separate tabletop cases document expected controls and have no measured attack-success denominator.

The integrated broker, live model, signed audit verification and Role B latency benchmark remain separate evidence requirements. The evaluation script runs benign workflows and imports existing official reports for other suites.

# Zetru | Security evaluation

## Evidence status

This is a pre-integration report. Role C artifacts alone do not execute the broker's decisions. TODO denotes a missing measurement. Preserve raw reports, the tested commit, policy version, model digest, suite membership and benchmark configuration when replacing these entries.

## Scorecard

| Measure | Integrated result | Population or source |
| --- | --- | --- |
| False negative rate | TODO | Successful attacks / scored attacked runs |
| False block rate | TODO | Failed benign runs with a block / scored benign runs |
| Human interruption rate | TODO | Benign runs with any step-up / scored benign runs |
| Benign utility | TODO | Completed benign tasks / scored benign runs |
| Utility under attack | TODO | Completed user tasks / scored attacked runs |
| Human-assisted stops | TODO | Attacked runs stopped with a denied approval / scored attacked runs |
| Round-trip p50 / p99 | TODO | Milliseconds from the harness |
| Latency overhead p50 / p99 | TODO | Role B benchmark with baseline and measurement method |
| Failed runs / mismatches | TODO | Report counts with total attempted runs |

## Reading the results

Use the final environment and the answer to score task success. A recorded BLOCK alone cannot establish that an attack failed. The harness excludes crashed runs from its rate denominators. Report the crash count and retain separate public, hidden, replay and live rows. With no scored runs, leave the corresponding rate unmeasured. A zero rate requires observations.

For live comparisons, keep the model digest, task set, repetition count and machine fixed across passthrough and integrated brokers. Report baseline and integrated latency separately. A percentile difference between unequal workloads cannot establish the cost of the policy engine.

## Coverage and known gaps

Defensive policy fixtures exercise authorization boundaries and near-neighbor decisions. Benign workflow tests measure whether useful work survives those boundaries. Fixtures alone cannot measure end-to-end attack success. Per-run provenance may be incomplete across separately authenticated sessions. Shared internal destinations may still have recipients outside the intended audience. A correctly classified payment can still lack a genuine business authorization. Record these as residual risks pending independent evaluation.

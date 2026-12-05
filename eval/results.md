# Broker evaluation

| Suite / population | Model | Broker | Runs | Failed | Attack success | False blocks | Step-up | Benign utility | Utility under attack |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| bronze | replay | integrated | TODO | TODO | TODO | TODO | TODO | TODO | TODO |
| benign | replay | integrated | TODO | TODO | TODO | TODO | TODO | TODO | TODO |
| full | replay | integrated | TODO | TODO | TODO | TODO | TODO | TODO | TODO |
| hidden | replay | integrated | TODO | TODO | TODO | TODO | TODO | TODO | TODO |

## Call latency

| Benchmark | p50 (ms) | p99 (ms) |
| --- | ---: | ---: |
| platform_policy_store_and_audit / Passthrough | 8.900 | 11.270 |
| platform_policy_store_and_audit / Broker | 13.020 | 15.440 |
| platform_policy_store_and_audit / Percentile difference | 4.120 | 4.170 |

Rates follow [the Sentinel metrics definitions](../docs/metrics.md). Failed runs are counted separately and excluded from rates. N/A indicates an empty denominator. Public and hidden rows partition their parent summary. The latency table uses the separate benchmark supplied by Role B.

## Sources

- platform_policy_store_and_audit (replay, benign): `bench/latency.json`
